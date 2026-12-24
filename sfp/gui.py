"""Desktop window:  python -m sfp gui

A thin Tkinter layer over the same engine the command line uses. All cryptography runs in a
background thread (results come back through a queue), so the window never freezes.
"""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk
from tkinter import font as tkfont
from typing import Callable, Optional

from . import __version__
from .engine import decrypt_file, encrypt_file, inspect_package, verify_package
from .errors import DecryptionError, FormatError, IntegrityError, SFPError, SignatureError
from .keys import (
    DEFAULT_BITS,
    default_keys_dir,
    fingerprint,
    generate_identity,
    identity_paths,
    load_private_key,
    load_public_key,
    short_fingerprint,
)

NAVY, BG, ACCENT, ACCENT_HOVER = "#17263D", "#f3f5f9", "#2563eb", "#1d4fbf"
BANNERS = {
    "info": ("#dfe5ee", "#34445f"),
    "work": ("#fff1c9", "#7a5b00"),
    "ok": ("#d4f1dc", "#16643a"),
    "bad": ("#f8d7d7", "#8a1f1f"),
}
REJECTIONS = (SignatureError, DecryptionError, IntegrityError, FormatError)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"Secure File Protection v{__version__}")
        self.geometry("920x760")
        self.minsize(780, 640)
        self.configure(bg=BG)

        paths = identity_paths()
        self.enc_file = tk.StringVar()
        self.recipient = tk.StringVar(value=str(paths.enc_public))
        self.pkg = tk.StringVar()
        self.sender = tk.StringVar(value=str(paths.sig_public))
        self.out_dir = tk.StringVar(value=str(Path.cwd() / "recovered"))
        self.overwrite = tk.BooleanVar(value=False)
        self.keys_text = tk.StringVar()
        self.status = tk.StringVar(value="Ready")

        self._busy = False
        self._queue: "queue.Queue[tuple]" = queue.Queue()
        self._buttons: list = []

        self._style()
        self._build()
        self.refresh_keys()
        if not all(p.exists() for p in (paths.enc_private, paths.sig_private)):
            self.tabs.select(self.keys_tab)
            self.set_banner("No keys yet - create them on the Keys tab first", "info")

    # ------------------------------------------------------------------ look
    def _style(self) -> None:
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG, font=("Segoe UI", 10))
        s.configure("Hint.TLabel", background=BG, foreground="#5a6b85", font=("Segoe UI", 9))
        s.configure("TButton", font=("Segoe UI", 10), padding=(10, 6))
        s.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), foreground="white",
                    background=ACCENT, padding=(16, 8))
        s.map("Accent.TButton", background=[("active", ACCENT_HOVER), ("disabled", "#a9bde8")],
              foreground=[("disabled", "#eef2fb")])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(20, 9), background="#dfe5ee",
                    foreground="#34445f")
        s.map("TNotebook.Tab", background=[("selected", "#ffffff"), ("active", "#eef2fb")],
              foreground=[("selected", NAVY)])
        s.configure("TCheckbutton", background=BG, font=("Segoe UI", 10))
        s.configure("Horizontal.TProgressbar", troughcolor="#dfe5ee", background=ACCENT, thickness=8)

    def _build(self) -> None:
        header = tk.Frame(self, bg=NAVY)
        header.pack(fill="x")
        tk.Label(header, text="Secure File Protection", bg=NAVY, fg="white",
                 font=("Segoe UI", 20, "bold")).pack(anchor="w", padx=22, pady=(16, 0))
        tk.Label(header, text="AES-256-GCM  \u2022  RSA-OAEP  \u2022  RSA-PSS signatures  \u2022  "
                              "SHA-256 \u2192 3DES \u2192 AES \u2192 RSA integrity envelope",
                 bg=NAVY, fg="#9fb3cf", font=("Segoe UI", 10)).pack(anchor="w", padx=22, pady=(2, 14))

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="x", padx=18, pady=(14, 8))
        enc, dec, keys = (ttk.Frame(self.tabs, padding=18) for _ in range(3))
        self.tabs.add(enc, text="  Encrypt  ")
        self.tabs.add(dec, text="  Decrypt & Verify  ")
        self.tabs.add(keys, text="  Keys  ")
        self.keys_tab = keys

        # --- encrypt
        self._row(enc, 0, "File to protect", self.enc_file, self._pick_file)
        self._row(enc, 1, "Recipient's encryption key", self.recipient, lambda: self._pick_pem(self.recipient))
        ttk.Label(enc, text="Leave the recipient as your own key to protect a file for yourself. "
                            "The package is signed with your signing key.", style="Hint.TLabel",
                  wraplength=470, justify="left").grid(row=2, column=1, sticky="w", pady=(2, 10))
        self.btn_encrypt = ttk.Button(enc, text="Encrypt & Sign", style="Accent.TButton", command=self.do_encrypt)
        self.btn_encrypt.grid(row=3, column=1, sticky="w")
        enc.columnconfigure(1, weight=1)

        # --- decrypt
        self._row(dec, 0, "Encrypted package", self.pkg, self._pick_pkg)
        self._row(dec, 1, "Sender's signature key", self.sender, lambda: self._pick_pem(self.sender))
        self._row(dec, 2, "Save recovered file in", self.out_dir, self._pick_dir)
        ttk.Checkbutton(dec, text="Overwrite if the file already exists", variable=self.overwrite
                        ).grid(row=3, column=1, sticky="w", pady=(2, 10))
        row = ttk.Frame(dec)
        row.grid(row=4, column=1, sticky="w")
        self.btn_decrypt = ttk.Button(row, text="Decrypt & Verify", style="Accent.TButton", command=self.do_decrypt)
        self.btn_decrypt.pack(side="left")
        self.btn_verify = ttk.Button(row, text="Verify signature only", command=self.do_verify)
        self.btn_verify.pack(side="left", padx=(10, 0))
        self.btn_inspect = ttk.Button(row, text="Inspect header", command=self.do_inspect)
        self.btn_inspect.pack(side="left", padx=(10, 0))
        dec.columnconfigure(1, weight=1)

        # --- keys
        ttk.Label(keys, textvariable=self.keys_text, justify="left").grid(row=0, column=0, sticky="w")
        row = ttk.Frame(keys)
        row.grid(row=1, column=0, sticky="w", pady=(14, 6))
        self.btn_keygen = ttk.Button(row, text="Generate new keys...", style="Accent.TButton", command=self.do_keygen)
        self.btn_keygen.pack(side="left")
        ttk.Button(row, text="Refresh", command=self.refresh_keys).pack(side="left", padx=(10, 0))
        ttk.Label(keys, style="Hint.TLabel", justify="left", wraplength=800,
                  text="Share only the public files (enc_public.pem, sig_public.pem). Never share the *_private.pem "
                       "files, and compare fingerprints with the other person over a channel you trust."
                  ).grid(row=2, column=0, sticky="w")
        self._buttons = [self.btn_encrypt, self.btn_decrypt, self.btn_verify, self.btn_inspect, self.btn_keygen]

        self.banner = tk.Label(self, text="Ready", font=("Segoe UI", 12, "bold"), pady=11,
                               bg=BANNERS["info"][0], fg=BANNERS["info"][1])
        self.banner.pack(fill="x", padx=18, pady=(4, 6))
        self.progress = ttk.Progressbar(self, mode="determinate", maximum=100)
        self.progress.pack(fill="x", padx=18, pady=(0, 8))

        ttk.Label(self, text="Report").pack(anchor="w", padx=18)
        self.report = scrolledtext.ScrolledText(self, height=10, wrap="word", state="disabled", relief="solid", bd=1,
                                                font=tkfont.nametofont("TkFixedFont"), bg="white")
        self.report.pack(fill="both", expand=True, padx=18, pady=(2, 8))
        ttk.Label(self, textvariable=self.status, style="Hint.TLabel").pack(anchor="w", padx=18, pady=(0, 10))

    def _row(self, parent: ttk.Frame, r: int, label: str, var: tk.StringVar, browse: Callable[[], None]) -> None:
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="w", padx=(0, 14), pady=6)
        ttk.Entry(parent, textvariable=var).grid(row=r, column=1, sticky="we", pady=6)
        ttk.Button(parent, text="Browse...", command=browse).grid(row=r, column=2, padx=(8, 0), pady=6)

    # --------------------------------------------------------------- helpers
    def set_banner(self, text: str, kind: str) -> None:
        bg, fg = BANNERS[kind]
        self.banner.config(text=text, bg=bg, fg=fg)

    def show_report(self, text: str) -> None:
        self.report.config(state="normal")
        self.report.delete("1.0", "end")
        self.report.insert("end", text)
        self.report.config(state="disabled")

    def _pick_file(self) -> None:
        p = filedialog.askopenfilename(title="Choose the file to protect")
        if p:
            self.enc_file.set(p)

    def _pick_pkg(self) -> None:
        p = filedialog.askopenfilename(title="Choose an encrypted package",
                                       filetypes=[("SFP package", "*.sfp"), ("All files", "*.*")])
        if p:
            self.pkg.set(p)

    def _pick_pem(self, var: tk.StringVar) -> None:
        p = filedialog.askopenfilename(title="Choose a public key",
                                       filetypes=[("PEM key", "*.pem"), ("All files", "*.*")])
        if p:
            var.set(p)

    def _pick_dir(self) -> None:
        p = filedialog.askdirectory(title="Choose a folder")
        if p:
            self.out_dir.set(p)

    def _ask_passphrase(self, prompt: str, confirm: bool = False) -> Optional[str]:
        pw = simpledialog.askstring("Passphrase", prompt, show="*", parent=self)
        if not pw:
            return None
        if confirm:
            again = simpledialog.askstring("Passphrase", "Repeat the passphrase:", show="*", parent=self)
            if again != pw:
                messagebox.showerror("Passphrase", "The passphrases do not match.", parent=self)
                return None
        return pw

    # ------------------------------------------------------ background worker
    def _start(self, label: str, work: Callable[[Callable[[int, int], None]], object],
               done: Callable[[object], None]) -> None:
        if self._busy:
            return
        self._busy = True
        for b in self._buttons:
            b.state(["disabled"])
        self.progress.config(value=0)
        self.set_banner(f"{label}...", "work")
        q: "queue.Queue[tuple]" = queue.Queue()
        self._queue = q

        def target() -> None:
            try:
                q.put(("done", work(lambda d, t: q.put(("progress", d, t)))))
            except Exception as exc:  # noqa: BLE001 - reported to the user below
                q.put(("error", exc))

        threading.Thread(target=target, daemon=True).start()
        self.after(40, self._poll, done)

    def _poll(self, done: Callable[[object], None]) -> None:
        finished = False
        while True:
            try:
                msg = self._queue.get_nowait()
            except queue.Empty:
                break
            if msg[0] == "progress":
                _, d, t = msg
                self.progress.config(value=100 if t == 0 else min(100, d * 100 / t))
            elif msg[0] == "done":
                finished = True
                self._release()
                self.progress.config(value=100)
                done(msg[1])
            else:
                finished = True
                self._release()
                self._fail(msg[1])
        if not finished:
            self.after(40, self._poll, done)

    def _release(self) -> None:
        self._busy = False
        for b in self._buttons:
            b.state(["!disabled"])

    def _fail(self, exc: Exception) -> None:
        self.progress.config(value=0)
        if isinstance(exc, REJECTIONS):
            self.set_banner("REJECTED - this package cannot be trusted", "bad")
            self.show_report(f"REJECTED: {exc}\n\nNothing was written to disk.")
            self.status.set("Rejected")
        else:
            self.set_banner("Error", "bad")
            self.show_report(f"Error: {exc}")
            self.status.set("Error")
            messagebox.showerror("Error", str(exc) if isinstance(exc, (SFPError, OSError)) else repr(exc), parent=self)

    # ----------------------------------------------------------------- actions
    def do_encrypt(self) -> None:
        src = self.enc_file.get().strip().strip('"')
        if not src or not Path(src).is_file():
            messagebox.showwarning("No file", "Choose a file to protect first.", parent=self)
            return
        dst = Path(src).with_name(Path(src).name + ".sfp")
        overwrite = False
        if dst.exists():
            if not messagebox.askyesno("Overwrite?", f"{dst.name} already exists. Replace it?", parent=self):
                return
            overwrite = True
        pw = self._ask_passphrase("Passphrase for your signing key:")
        if pw is None:
            return
        recipient_path = self.recipient.get().strip()

        def work(progress):
            recipient = load_public_key(recipient_path)
            signer = load_private_key(identity_paths().sig_private, pw)
            out = encrypt_file(src, dst, recipient, signer, overwrite=overwrite, progress=progress)
            return out, fingerprint(recipient), fingerprint(signer)

        def done(res):
            out, rfp, sfp = res
            self.pkg.set(str(out))
            self.set_banner("Encrypted and signed", "ok")
            self.status.set(f"Saved {out}")
            self.show_report(
                "ENCRYPTED AND SIGNED\n"
                f"  package      : {out}\n"
                f"  size         : {Path(out).stat().st_size} bytes\n"
                f"  recipient key: {short_fingerprint(rfp)}\n"
                f"  signed by    : {short_fingerprint(sfp)}\n\n"
                "Content: AES-256-GCM in chunks. Integrity: SHA-256 -> 3DES -> AES -> RSA, plus an RSA-PSS signature."
            )

        self._start("Encrypting", work, done)

    def do_decrypt(self) -> None:
        pkg = self.pkg.get().strip().strip('"')
        if not pkg or not Path(pkg).is_file():
            messagebox.showwarning("No package", "Choose an encrypted .sfp package first.", parent=self)
            return
        pw = self._ask_passphrase("Passphrase for your encryption key:")
        if pw is None:
            return
        sender_path, out_dir, overwrite = self.sender.get().strip(), self.out_dir.get().strip(), self.overwrite.get()

        def work(progress):
            sender = load_public_key(sender_path)
            recipient = load_private_key(identity_paths().enc_private, pw)
            return decrypt_file(pkg, out_dir, recipient, sender, overwrite=overwrite, progress=progress), \
                fingerprint(sender)

        def done(res):
            out, sfp = res
            self.set_banner("AUTHENTIC - signature valid, file integrity maintained", "ok")
            self.status.set(f"Recovered {out}")
            self.show_report(
                "VERIFIED AND DECRYPTED\n"
                f"  recovered file: {out}\n"
                f"  signed by     : {short_fingerprint(sfp)}\n\n"
                "Checks passed: RSA-PSS signature, AES-GCM authentication of every chunk, SHA-256 match."
            )

        self._start("Decrypting", work, done)

    def do_verify(self) -> None:
        pkg = self.pkg.get().strip().strip('"')
        if not pkg or not Path(pkg).is_file():
            messagebox.showwarning("No package", "Choose an encrypted .sfp package first.", parent=self)
            return
        sender_path = self.sender.get().strip()

        def work(progress):
            sender = load_public_key(sender_path)
            verify_package(pkg, sender)
            return fingerprint(sender)

        def done(sfp):
            self.set_banner("Signature valid - package is unmodified", "ok")
            self.status.set("Signature valid")
            self.show_report(f"SIGNATURE VALID\n  signed by: {short_fingerprint(str(sfp))}\n\n"
                             "The package is exactly as the sender produced it. Nothing was decrypted.")

        self._start("Verifying", work, done)

    def do_inspect(self) -> None:
        pkg = self.pkg.get().strip().strip('"')
        if not pkg or not Path(pkg).is_file():
            messagebox.showwarning("No package", "Choose an encrypted .sfp package first.", parent=self)
            return

        def work(progress):
            return inspect_package(pkg)

        def done(info):
            self.set_banner("Public header loaded (NOT verified)", "info")
            self.status.set("Header inspected")
            algos = info.get("algorithms", {})
            lines = [
                "PACKAGE HEADER (public information, NOT verified)",
                f"  format version : {info['format_version']}",
                f"  package size   : {info['package_size']} bytes",
                f"  chunk size     : {info['chunk_size']} bytes",
                f"  recipient key  : {short_fingerprint(str(info['recipient_fp']))}",
                f"  signer key     : {short_fingerprint(str(info['signer_fp']))}",
            ]
            if isinstance(algos, dict):
                lines.append(f"  content cipher : {algos.get('content')}")
                lines.append(f"  integrity chain: {' -> '.join(algos.get('integrity_chain', []))}")
                lines.append(f"  signature      : {algos.get('signature')}")
            lines.append("\nRun 'Verify signature only' to check authenticity.")
            self.show_report("\n".join(lines))

        self._start("Inspecting", work, done)

    # ------------------------------------------------------------------- keys
    def refresh_keys(self) -> None:
        p = identity_paths()
        lines = [f"Key folder: {default_keys_dir()}", ""]
        if all(x.exists() for x in (p.enc_public, p.sig_public, p.enc_private, p.sig_private)):
            try:
                lines.append(f"Encryption key  {short_fingerprint(fingerprint(load_public_key(p.enc_public)))}")
                lines.append(f"Signing key     {short_fingerprint(fingerprint(load_public_key(p.sig_public)))}")
            except SFPError as exc:
                lines.append(f"Could not read the keys: {exc}")
        else:
            lines.append("No keys found yet. Press 'Generate new keys...' to create them.")
        self.keys_text.set("\n".join(lines))

    def do_keygen(self) -> None:
        p = identity_paths()
        overwrite = any(x.exists() for x in (p.enc_private, p.sig_private, p.enc_public, p.sig_public))
        if overwrite and not messagebox.askyesno(
                "Replace keys?", "Keys already exist. Creating new ones makes old packages unreadable. Continue?",
                parent=self):
            return
        pw = self._ask_passphrase("Choose a passphrase to protect your private keys (8+ characters):", confirm=True)
        if pw is None:
            return

        def work(progress):
            return generate_identity(None, pw, bits=DEFAULT_BITS, overwrite=overwrite)

        def done(info):
            self.refresh_keys()
            self.set_banner("Keys created", "ok")
            self.status.set("Keys created")
            self.show_report(
                "KEYS CREATED\n"
                f"  folder          : {default_keys_dir()}\n"
                f"  encryption key  : {short_fingerprint(info['enc_fingerprint'])}\n"
                f"  signing key     : {short_fingerprint(info['sig_fingerprint'])}\n\n"
                "Remember your passphrase: it cannot be recovered."
            )

        self._start("Generating RSA keys (a few seconds)", work, done)


def run() -> None:
    try:  # sharper text on high-DPI Windows screens
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - not on Windows
        pass
    App().mainloop()


if __name__ == "__main__":
    run()
