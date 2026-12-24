"""Command-line interface:  python -m sfp <command>   (or ``sfp <command>`` once installed)."""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path
from typing import Callable, List, Optional

from . import __version__
from .engine import decrypt_file, encrypt_file, inspect_package, verify_package
from .errors import (
    BadPassphraseError,
    DecryptionError,
    FormatError,
    IntegrityError,
    KeyMismatchError,
    SFPError,
    SignatureError,
)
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

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_TAMPERED = 3  # package rejected: bad signature, failed authentication, hash mismatch, or invalid format


def _passphrase(prompt: str, confirm: bool = False) -> str:
    env = os.environ.get("SFP_PASSPHRASE")  # for scripts and CI; avoid on shared machines
    if env:
        return env
    pw = getpass.getpass(prompt)
    if confirm and getpass.getpass("Repeat passphrase: ") != pw:
        raise SFPError("The passphrases do not match.")
    return pw


def _progress(label: str) -> Optional[Callable[[int, int], None]]:
    if not sys.stderr.isatty():
        return None

    def show(done: int, total: int) -> None:
        pct = 100 if total == 0 else int(done * 100 / total)
        end = "\n" if done >= total else ""
        print(f"\r{label} {pct:3d}%", end=end, file=sys.stderr, flush=True)

    return show


def _keys_dir(args: argparse.Namespace) -> Path:
    return Path(args.keys_dir) if args.keys_dir else default_keys_dir()


# ------------------------------------------------------------------------ commands
def cmd_keygen(args: argparse.Namespace) -> int:
    keys_dir = _keys_dir(args)
    pw = _passphrase("Choose a passphrase to protect your private keys: ", confirm=True)
    print(f"Generating two RSA-{args.bits} key pairs (encryption + signing); this can take a few seconds...")
    info = generate_identity(keys_dir, pw, bits=args.bits, overwrite=args.force)
    p = identity_paths(keys_dir)
    print(f"\nKeys saved in {keys_dir}")
    print(f"  encryption key fingerprint : {short_fingerprint(info['enc_fingerprint'])}")
    print(f"  signing key fingerprint    : {short_fingerprint(info['sig_fingerprint'])}")
    print("\nShare ONLY the public files (never the *_private.pem files):")
    print(f"  {p.enc_public.name}  - lets others encrypt files for you")
    print(f"  {p.sig_public.name}  - lets others verify packages signed by you")
    return EXIT_OK


def cmd_encrypt(args: argparse.Namespace) -> int:
    paths = identity_paths(_keys_dir(args))
    recipient = load_public_key(args.recipient or paths.enc_public)
    signer = load_private_key(paths.sig_private, _passphrase("Passphrase for your signing key: "))
    src = Path(args.file)
    dst = Path(args.output) if args.output else src.with_name(src.name + ".sfp")
    out = encrypt_file(src, dst, recipient, signer, overwrite=args.force, progress=_progress("Encrypting"))
    print(f"Encrypted and signed: {out}")
    print(f"  recipient key : {short_fingerprint(fingerprint(recipient))}")
    print(f"  signed by     : {short_fingerprint(fingerprint(signer))}")
    return EXIT_OK


def cmd_decrypt(args: argparse.Namespace) -> int:
    paths = identity_paths(_keys_dir(args))
    sender = load_public_key(args.sender or paths.sig_public)
    recipient = load_private_key(paths.enc_private, _passphrase("Passphrase for your encryption key: "))
    out_dir = Path(args.out_dir) if args.out_dir else Path.cwd() / "recovered"
    out = decrypt_file(args.package, out_dir, recipient, sender, overwrite=args.force, progress=_progress("Decrypting"))
    print("Signature valid, every chunk authenticated, SHA-256 matches.")
    print(f"Recovered file: {out}")
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    paths = identity_paths(_keys_dir(args))
    sender = load_public_key(args.sender or paths.sig_public)
    verify_package(args.package, sender)
    print(f"Signature valid. Signed by {short_fingerprint(fingerprint(sender))}; the package is unmodified.")
    return EXIT_OK


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from .gui import run
    except ImportError as exc:  # Tkinter is optional
        raise SFPError("Tkinter is not available in this Python installation, so the window cannot open.") from exc
    run()
    return EXIT_OK


def cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_package(args.package)
    print("Package header (public information, NOT verified):")
    print(f"  format version : {info['format_version']}")
    print(f"  package size   : {info['package_size']} bytes")
    print(f"  chunk size     : {info['chunk_size']} bytes")
    print(f"  recipient key  : {short_fingerprint(str(info['recipient_fp']))}")
    print(f"  signer key     : {short_fingerprint(str(info['signer_fp']))}")
    algos = info.get("algorithms", {})
    if isinstance(algos, dict):
        print(f"  content cipher : {algos.get('content')}")
        print(f"  integrity chain: {' -> '.join(algos.get('integrity_chain', []))}")
        print(f"  signature      : {algos.get('signature')}")
    print("Run 'verify' to check the signature.")
    return EXIT_OK


# ---------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sfp",
        description="Authenticated file encryption: AES-256-GCM + RSA-OAEP + RSA-PSS signatures, "
        "with a SHA-256 -> 3DES -> AES -> RSA integrity envelope.",
    )
    parser.add_argument("--version", action="version", version=f"sfp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--keys-dir", help="folder holding your keys (default: ~/.sfp/keys or $SFP_KEYS_DIR)")

    p = sub.add_parser("keygen", help="create your encryption + signing key pairs")
    common(p)
    p.add_argument("--bits", type=int, default=DEFAULT_BITS, help=f"RSA size (default {DEFAULT_BITS})")
    p.add_argument("--force", action="store_true", help="replace existing keys")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("encrypt", help="encrypt and sign a file")
    common(p)
    p.add_argument("file")
    p.add_argument("-o", "--output", help="output path (default: <file>.sfp)")
    p.add_argument("--recipient", help="recipient's enc_public.pem (default: your own)")
    p.add_argument("--force", action="store_true", help="overwrite an existing output file")
    p.set_defaults(func=cmd_encrypt)

    p = sub.add_parser("decrypt", help="verify, decrypt and integrity-check a package")
    common(p)
    p.add_argument("package")
    p.add_argument("-o", "--out-dir", help="where to put the recovered file (default: ./recovered)")
    p.add_argument("--sender", help="sender's sig_public.pem (default: your own)")
    p.add_argument("--force", action="store_true", help="overwrite an existing recovered file")
    p.set_defaults(func=cmd_decrypt)

    p = sub.add_parser("verify", help="check a package's signature without decrypting")
    common(p)
    p.add_argument("package")
    p.add_argument("--sender", help="sender's sig_public.pem (default: your own)")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("gui", help="open the desktop window")
    p.set_defaults(func=cmd_gui)

    p = sub.add_parser("inspect", help="show a package's public header")
    p.add_argument("package")
    p.set_defaults(func=cmd_inspect)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (SignatureError, DecryptionError, IntegrityError, FormatError) as exc:
        # The package itself is not trustworthy: altered, damaged, forged or not a package at all.
        print(f"REJECTED: {exc}", file=sys.stderr)
        return EXIT_TAMPERED
    except (BadPassphraseError, KeyMismatchError, SFPError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\ncancelled", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
