import pytest
from Crypto.PublicKey import RSA

from sfp.cli import main
from sfp.errors import BadPassphraseError, SFPError
from sfp.keys import (
    fingerprint,
    generate_identity,
    identity_paths,
    load_private_key,
    load_public_key,
)

PW = "correct horse battery"


def test_generate_and_load_identity(tmp_path):
    info = generate_identity(tmp_path, PW, bits=2048)
    p = identity_paths(tmp_path)
    enc = load_private_key(p.enc_private, PW)
    assert fingerprint(enc) == info["enc_fingerprint"]
    assert fingerprint(load_public_key(p.sig_public)) == info["sig_fingerprint"]
    assert info["enc_fingerprint"] != info["sig_fingerprint"]  # two independent keys


def test_private_key_is_encrypted_on_disk(tmp_path):
    generate_identity(tmp_path, PW, bits=2048)
    pem = identity_paths(tmp_path).enc_private.read_text()
    assert "BEGIN ENCRYPTED PRIVATE KEY" in pem


def test_wrong_passphrase_rejected(tmp_path):
    generate_identity(tmp_path, PW, bits=2048)
    with pytest.raises(BadPassphraseError):
        load_private_key(identity_paths(tmp_path).enc_private, "not the passphrase")


def test_weak_inputs_rejected(tmp_path):
    with pytest.raises(SFPError):
        generate_identity(tmp_path, "short", bits=2048)
    with pytest.raises(SFPError):
        generate_identity(tmp_path, PW, bits=1024)


def test_keys_not_overwritten_without_force(tmp_path):
    generate_identity(tmp_path, PW, bits=2048)
    with pytest.raises(SFPError):
        generate_identity(tmp_path, PW, bits=2048)
    generate_identity(tmp_path, PW, bits=2048, overwrite=True)


def test_cli_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SFP_PASSPHRASE", PW)
    keys = str(tmp_path / "keys")
    assert main(["keygen", "--keys-dir", keys, "--bits", "2048"]) == 0

    doc = tmp_path / "plan.txt"
    doc.write_text("launch codes: 0000")
    pkg = tmp_path / "plan.txt.sfp"
    assert main(["encrypt", str(doc), "-o", str(pkg), "--keys-dir", keys]) == 0
    assert main(["inspect", str(pkg)]) == 0
    assert main(["verify", str(pkg), "--keys-dir", keys]) == 0

    out = tmp_path / "recovered"
    assert main(["decrypt", str(pkg), "-o", str(out), "--keys-dir", keys]) == 0
    assert (out / "plan.txt").read_text() == "launch codes: 0000"

    # tamper: the CLI must refuse with the dedicated exit code and leave nothing behind
    raw = bytearray(pkg.read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    pkg.write_bytes(bytes(raw))
    out2 = tmp_path / "recovered2"
    assert main(["decrypt", str(pkg), "-o", str(out2), "--keys-dir", keys]) == 3
    assert main(["verify", str(pkg), "--keys-dir", keys]) == 3
    assert not out2.exists() or not list(out2.iterdir())
    assert "REJECTED" in capsys.readouterr().err


def test_cli_missing_file_is_clean_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SFP_PASSPHRASE", PW)
    keys = str(tmp_path / "keys")
    main(["keygen", "--keys-dir", keys, "--bits", "2048"])
    assert main(["encrypt", str(tmp_path / "nope.txt"), "--keys-dir", keys]) == 1
    assert "error:" in capsys.readouterr().err


def test_cli_mismatched_passphrase_confirmation(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("SFP_PASSPHRASE", raising=False)
    prompts = iter(["first passphrase", "second passphrase"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(prompts))
    assert main(["keygen", "--keys-dir", str(tmp_path / "keys"), "--bits", "2048"]) == 1
    assert "do not match" in capsys.readouterr().err
