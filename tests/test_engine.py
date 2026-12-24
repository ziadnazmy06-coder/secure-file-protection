import io
import zipfile
from pathlib import Path

import pytest
from Crypto.Cipher import DES3
from Crypto.Hash import SHA256
from Crypto.Signature import pss

from sfp import engine
from sfp.engine import (
    _new_3des_key,
    _safe_name,
    decrypt_file,
    encrypt_file,
    inspect_package,
    verify_package,
)
from sfp.errors import (
    DecryptionError,
    FormatError,
    IntegrityError,
    KeyMismatchError,
    OutputExistsError,
    SFPError,
    SignatureError,
)

CHUNK = 64  # tiny chunks so small test files exercise multi-chunk logic


def make_package(tmp_path, alice_sig, bob_enc, data=b"hello secure world " * 20, name="note.txt", chunk=CHUNK):
    src = tmp_path / name
    src.write_bytes(data)
    pkg = tmp_path / (name + ".sfp")
    encrypt_file(src, pkg, bob_enc.publickey(), alice_sig, chunk_size=chunk)
    return src, pkg


def resign(pkg: Path, signer_priv):
    """Re-sign a modified package (models an attacker who holds the signing key)."""
    data = pkg.read_bytes()
    sig_len = int.from_bytes(data[-2:], "big")
    body = data[: len(data) - 2 - sig_len]
    sig = pss.new(signer_priv).sign(SHA256.new(body))
    pkg.write_bytes(body + sig + len(sig).to_bytes(2, "big"))


# ----------------------------------------------------------------- round trips
@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 128, 1000])
def test_roundtrip_sizes_around_chunk_boundaries(tmp_path, alice_sig, bob_enc, size):
    data = bytes((i * 7) % 256 for i in range(size))
    src, pkg = make_package(tmp_path, alice_sig, bob_enc, data=data)
    out = decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())
    assert out.read_bytes() == data
    assert out.name == "note.txt"


def test_roundtrip_docx_like_binary(tmp_path, alice_sig, bob_enc):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", "<w>" + "text" * 5000 + "</w>")
    src, pkg = make_package(tmp_path, alice_sig, bob_enc, data=buf.getvalue(), name="report.docx", chunk=4096)
    out = decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())
    assert out.read_bytes() == buf.getvalue()
    zipfile.ZipFile(out).testzip()  # still a valid zip


def test_default_chunk_size_roundtrip(tmp_path, alice_sig, bob_enc):
    src = tmp_path / "big.bin"
    src.write_bytes(b"\xab" * (2 * 1024 * 1024 + 17))  # crosses the 1 MiB default chunk size twice
    pkg = tmp_path / "big.bin.sfp"
    encrypt_file(src, pkg, bob_enc.publickey(), alice_sig)
    out = decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())
    assert out.read_bytes() == src.read_bytes()


def test_two_encryptions_of_same_file_differ(tmp_path, alice_sig, bob_enc):
    src = tmp_path / "a.txt"
    src.write_bytes(b"same content")
    p1, p2 = tmp_path / "1.sfp", tmp_path / "2.sfp"
    encrypt_file(src, p1, bob_enc.publickey(), alice_sig)
    encrypt_file(src, p2, bob_enc.publickey(), alice_sig)
    assert p1.read_bytes() != p2.read_bytes()


def test_file_name_is_not_visible_in_package(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc, name="secret_salaries_2026.txt")
    assert b"secret_salaries" not in pkg.read_bytes()


def test_progress_callback_reports_completion(tmp_path, alice_sig, bob_enc):
    src = tmp_path / "p.bin"
    src.write_bytes(b"x" * 500)
    calls = []
    encrypt_file(src, tmp_path / "p.sfp", bob_enc.publickey(), alice_sig, chunk_size=CHUNK,
                 progress=lambda d, t: calls.append((d, t)))
    assert calls[-1] == (500, 500)


# --------------------------------------------------------------------- tampering
def test_body_tamper_rejected_before_any_output(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    raw = bytearray(pkg.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    pkg.write_bytes(bytes(raw))
    out_dir = tmp_path / "out"
    with pytest.raises(SignatureError):
        decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey())
    assert not out_dir.exists() or not list(out_dir.iterdir())  # no plaintext, no temp files
    with pytest.raises(SignatureError):
        verify_package(pkg, alice_sig.publickey())


def test_header_tamper_rejected(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    raw = pkg.read_bytes()
    assert b'"chunk_size":64' in raw
    pkg.write_bytes(raw.replace(b'"chunk_size":64', b'"chunk_size":65'))
    with pytest.raises(SignatureError):
        decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())


@pytest.mark.parametrize("cut", [1, 10, 100, 400])
def test_truncation_rejected(tmp_path, alice_sig, bob_enc, cut):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    pkg.write_bytes(pkg.read_bytes()[:-cut])
    with pytest.raises(SFPError):
        decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())


def test_garbage_file_rejected(tmp_path, alice_sig, bob_enc):
    junk = tmp_path / "junk.sfp"
    junk.write_bytes(b"this is definitely not a package" * 10)
    with pytest.raises(FormatError):
        decrypt_file(junk, tmp_path / "out", bob_enc, alice_sig.publickey())


def test_signed_tamper_still_caught_by_gcm(tmp_path, alice_sig, bob_enc):
    """Defence in depth: even a validly re-signed package with altered ciphertext fails."""
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    raw = bytearray(pkg.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    pkg.write_bytes(bytes(raw))
    resign(pkg, alice_sig)
    out_dir = tmp_path / "out"
    with pytest.raises((DecryptionError, FormatError)):
        decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey())
    assert not list(out_dir.glob("*"))


def test_integrity_envelope_catches_substituted_digest(tmp_path, alice_sig, bob_enc, monkeypatch):
    """If the protected digest does not match the data, the SHA-256 check fires."""
    original = engine._seal_integrity
    monkeypatch.setattr(engine, "_seal_integrity", lambda digest, *a: original(b"\x11" * 32, *a))
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    out_dir = tmp_path / "out"
    with pytest.raises(IntegrityError):
        decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey())
    assert not list(out_dir.glob("*"))  # the unverified plaintext was discarded


# ------------------------------------------------------------ keys and authenticity
def test_attacker_package_rejected_by_sender_key(tmp_path, alice_sig, bob_enc, mallory):
    """The weakness of v1: anyone with Bob's public key could forge a package. Not any more."""
    src = tmp_path / "evil.txt"
    src.write_bytes(b"pay mallory")
    pkg = tmp_path / "evil.sfp"
    encrypt_file(src, pkg, bob_enc.publickey(), mallory)  # valid package, signed by Mallory
    with pytest.raises(KeyMismatchError):
        decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())
    # Bob can see exactly who signed it
    assert inspect_package(pkg)["signer_fp"] != inspect_package(make_package(tmp_path, alice_sig, bob_enc)[1])["signer_fp"]


def test_wrong_recipient_key_rejected(tmp_path, alice_sig, bob_enc, mallory):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    with pytest.raises(KeyMismatchError):
        decrypt_file(pkg, tmp_path / "out", mallory, alice_sig.publickey())


def test_verify_needs_no_private_decryption_key(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    info = verify_package(pkg, alice_sig.publickey())
    assert info["format_version"] == 2


def test_small_recipient_key_refused(tmp_path, alice_sig):
    from Crypto.PublicKey import RSA

    weak = RSA.generate(1024)
    src = tmp_path / "a.txt"
    src.write_bytes(b"x")
    with pytest.raises(SFPError):
        encrypt_file(src, tmp_path / "a.sfp", weak.publickey(), alice_sig)


# ----------------------------------------------------------------- file handling
def test_existing_output_not_overwritten(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    out_dir = tmp_path / "out"
    decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey())
    with pytest.raises(OutputExistsError):
        decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey())
    decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey(), overwrite=True)


def test_encrypt_refuses_existing_output(tmp_path, alice_sig, bob_enc):
    src, pkg = make_package(tmp_path, alice_sig, bob_enc)
    with pytest.raises(OutputExistsError):
        encrypt_file(src, pkg, bob_enc.publickey(), alice_sig)


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd"),
    ("..\\..\\windows\\system32\\evil.dll", "evil.dll"),
    ("normal name.docx", "normal name.docx"),
])
def test_safe_name_strips_directories(raw, expected):
    assert _safe_name(raw) == expected


@pytest.mark.parametrize("bad", ["", ".", "..", "dir/", "a\x00b"])
def test_safe_name_rejects_unsafe(bad):
    with pytest.raises(FormatError):
        _safe_name(bad)


# ------------------------------------------------------------------------- 3DES
def test_3des_key_is_valid_three_key():
    for _ in range(50):
        key = _new_3des_key()
        assert len(key) == 24
        assert len({key[:8], key[8:16], key[16:]}) == 3   # three independent keys
        DES3.new(key, DES3.MODE_CBC, b"\x00" * 8)          # accepted by the library


def test_integrity_envelope_roundtrip(bob_enc):
    digest = SHA256.new(b"data").digest()
    des3, layer = _new_3des_key(), b"k" * 32
    blob = engine._seal_integrity(digest, des3, layer, bob_enc.publickey())
    assert len(blob) == bob_enc.size_in_bytes()
    assert engine._open_integrity(blob, des3, layer, bob_enc) == digest
    with pytest.raises(DecryptionError):
        engine._open_integrity(blob, _new_3des_key(), layer, bob_enc)


def test_chunk_reordering_caught_even_if_resigned(tmp_path, alice_sig, bob_enc):
    """Swapping two chunks must fail authentication (nonce counter), even with a valid signature."""
    data = bytes(range(256)) * 2  # 512 bytes = 8 full chunks of 64
    _, pkg = make_package(tmp_path, alice_sig, bob_enc, data=data)
    raw = bytearray(pkg.read_bytes())
    header_len = int.from_bytes(raw[5:9], "big")
    start = 9 + header_len
    rec = 1 + 4 + CHUNK + 16                       # one full chunk record
    first, second = raw[start:start + rec], raw[start + rec:start + 2 * rec]
    raw[start:start + rec], raw[start + rec:start + 2 * rec] = second, first
    pkg.write_bytes(bytes(raw))
    resign(pkg, alice_sig)
    with pytest.raises(DecryptionError):
        decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())


def test_unicode_filename_roundtrip(tmp_path, alice_sig, bob_enc):
    name = "تقرير_سري_café.txt"
    data = "hello unicode 🔐".encode("utf-8")
    _, pkg = make_package(tmp_path, alice_sig, bob_enc, data=data, name=name)
    out = decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())
    assert out.name == name
    assert out.read_bytes() == data


def test_resigned_tampered_integrity_blob_rejected(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    raw = bytearray(pkg.read_bytes())
    sig_len = int.from_bytes(raw[-2:], "big")
    sig_start = len(raw) - 2 - sig_len
    int_len = int.from_bytes(raw[sig_start - 2:sig_start], "big")
    int_start = sig_start - 2 - int_len
    raw[int_start] ^= 0x01
    pkg.write_bytes(bytes(raw))
    resign(pkg, alice_sig)
    out_dir = tmp_path / "out"
    with pytest.raises(DecryptionError):
        decrypt_file(pkg, out_dir, bob_enc, alice_sig.publickey())
    assert not out_dir.exists() or not list(out_dir.iterdir())


def test_resigned_flipped_final_flag_rejected(tmp_path, alice_sig, bob_enc):
    """The final-chunk flag is authenticated as GCM AAD, so flipping it fails decryption."""
    data = b"a" * CHUNK  # exactly one full chunk with final flag 0x01
    _, pkg = make_package(tmp_path, alice_sig, bob_enc, data=data)
    raw = bytearray(pkg.read_bytes())
    header_len = int.from_bytes(raw[5:9], "big")
    flag_pos = 9 + header_len
    assert raw[flag_pos] == 1
    raw[flag_pos] = 0
    pkg.write_bytes(bytes(raw))
    resign(pkg, alice_sig)
    with pytest.raises(DecryptionError):
        decrypt_file(pkg, tmp_path / "out", bob_enc, alice_sig.publickey())


def test_invalid_header_and_signature_lengths_rejected(tmp_path, alice_sig, bob_enc):
    _, pkg = make_package(tmp_path, alice_sig, bob_enc)
    original = pkg.read_bytes()

    bad_header = bytearray(original)
    bad_header[5:9] = (engine.MAX_HEADER_SIZE + 1).to_bytes(4, "big")
    p_hdr = tmp_path / "bad_hdr.sfp"
    p_hdr.write_bytes(bytes(bad_header))
    with pytest.raises(FormatError):
        inspect_package(p_hdr)

    bad_sig = bytearray(original)
    bad_sig[-2:] = (2048).to_bytes(2, "big")
    p_sig = tmp_path / "bad_sig.sfp"
    p_sig.write_bytes(bytes(bad_sig))
    with pytest.raises(FormatError):
        decrypt_file(p_sig, tmp_path / "out", bob_enc, alice_sig.publickey())
