"""Drives the real Tkinter window. Skipped automatically when there is no display (e.g. plain CI)."""
import gc
import time

import pytest

tk = pytest.importorskip("tkinter")

from sfp.keys import generate_identity  # noqa: E402

PW = "gui test passphrase"


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("SFP_KEYS_DIR", str(tmp_path / "keys"))
    generate_identity(tmp_path / "keys", PW, bits=2048)
    from sfp import gui

    try:
        window = gui.App()
    except tk.TclError:
        pytest.skip("no display available")
    window.withdraw()
    monkeypatch.setattr(gui.simpledialog, "askstring", lambda *a, **k: PW)
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: True)
    monkeypatch.setattr(gui.messagebox, "showerror", lambda *a, **k: None)
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda *a, **k: None)
    yield window
    window.destroy()
    del window
    gc.collect()  # free Tk variables on the main thread


def pump(window, timeout=60):
    end = time.time() + timeout
    while window._busy and time.time() < end:
        window.update()
        time.sleep(0.01)
    window.update()
    assert not window._busy, "operation did not finish"


def test_encrypt_decrypt_through_the_window(app, tmp_path):
    doc = tmp_path / "plan.txt"
    doc.write_text("launch codes: 0000")
    app.enc_file.set(str(doc))
    app.do_encrypt()
    pump(app)
    assert "Encrypted and signed" in app.banner.cget("text")
    assert (tmp_path / "plan.txt.sfp").exists()
    assert app.pkg.get().endswith("plan.txt.sfp")  # decrypt tab is pre-filled

    app.do_verify()
    pump(app)
    assert "Signature valid" in app.banner.cget("text")

    app.do_inspect()
    pump(app)
    assert "NOT verified" in app.banner.cget("text")
    assert "format version" in app.report.get("1.0", "end")

    app.out_dir.set(str(tmp_path / "out"))
    app.do_decrypt()
    pump(app)
    assert "AUTHENTIC" in app.banner.cget("text")
    assert (tmp_path / "out" / "plan.txt").read_text() == "launch codes: 0000"


def test_tampered_package_shows_rejection_and_writes_nothing(app, tmp_path):
    doc = tmp_path / "plan.txt"
    doc.write_text("x" * 5000)
    app.enc_file.set(str(doc))
    app.do_encrypt()
    pump(app)

    pkg = tmp_path / "plan.txt.sfp"
    raw = bytearray(pkg.read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    pkg.write_bytes(bytes(raw))

    app.out_dir.set(str(tmp_path / "out"))
    app.do_decrypt()
    pump(app)
    assert "REJECTED" in app.banner.cget("text")
    assert not (tmp_path / "out").exists() or not list((tmp_path / "out").iterdir())


def test_wrong_passphrase_is_reported_not_crashed(app, tmp_path, monkeypatch):
    from sfp import gui

    doc = tmp_path / "a.txt"
    doc.write_text("hello")
    app.enc_file.set(str(doc))
    monkeypatch.setattr(gui.simpledialog, "askstring", lambda *a, **k: "definitely wrong")
    app.do_encrypt()
    pump(app)
    assert app.banner.cget("text") == "Error"
    assert not (tmp_path / "a.txt.sfp").exists()


def test_buttons_are_locked_while_working_and_released_after(app, tmp_path):
    doc = tmp_path / "b.txt"
    doc.write_text("data")
    app.enc_file.set(str(doc))
    app.do_encrypt()
    assert app._busy and "disabled" in app.btn_encrypt.state()
    pump(app)
    assert "disabled" not in app.btn_encrypt.state()
