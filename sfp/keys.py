"""RSA key management.

An *identity* is two independent RSA key pairs, because using one key for both
encryption and signing is discouraged:

* ``enc_*``  - receives files (RSA-OAEP key wrapping)
* ``sig_*``  - signs packages (RSA-PSS)

Private keys are stored as PKCS#8 PEM encrypted with a passphrase
(scrypt + AES-256-CBC), never in plain text.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Union

from Crypto.PublicKey import RSA

from .errors import BadPassphraseError, SFPError

DEFAULT_BITS = 3072
MIN_BITS = 2048
MIN_PASSPHRASE_LEN = 8
PROTECTION = "scryptAndAES256-CBC"

PathLike = Union[str, "os.PathLike[str]"]


@dataclass(frozen=True)
class IdentityPaths:
    enc_private: Path
    enc_public: Path
    sig_private: Path
    sig_public: Path


def default_keys_dir() -> Path:
    """Keys live outside the project folder so they can never be committed by accident."""
    env = os.environ.get("SFP_KEYS_DIR")
    return Path(env) if env else Path.home() / ".sfp" / "keys"


def identity_paths(keys_dir: Optional[PathLike] = None) -> IdentityPaths:
    d = Path(keys_dir) if keys_dir else default_keys_dir()
    return IdentityPaths(
        enc_private=d / "enc_private.pem",
        enc_public=d / "enc_public.pem",
        sig_private=d / "sig_private.pem",
        sig_public=d / "sig_public.pem",
    )


def fingerprint(key: RSA.RsaKey) -> str:
    """SHA-256 of the DER-encoded public key, as lowercase hex."""
    der = key.publickey().export_key(format="DER")
    return hashlib.sha256(der).hexdigest()


def short_fingerprint(fp: str) -> str:
    """Human-friendly form for comparing keys out of band, e.g. ``a1b2:c3d4:e5f6:0718``."""
    return ":".join(fp[i:i + 4] for i in range(0, 16, 4))


def _write(path: Path, data: bytes, private: bool) -> None:
    mode = 0o600 if private else 0o644
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, mode)  # no-op on Windows
    except OSError:
        pass


def generate_identity(
    keys_dir: Optional[PathLike],
    passphrase: str,
    bits: int = DEFAULT_BITS,
    overwrite: bool = False,
) -> Dict[str, str]:
    """Create the encryption and signing key pairs. Returns their fingerprints."""
    if bits < MIN_BITS:
        raise SFPError(f"RSA keys must be at least {MIN_BITS} bits.")
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise SFPError(f"Use a passphrase of at least {MIN_PASSPHRASE_LEN} characters.")

    paths = identity_paths(keys_dir)
    paths.enc_private.parent.mkdir(parents=True, exist_ok=True)
    existing = [p for p in (paths.enc_private, paths.enc_public, paths.sig_private, paths.sig_public) if p.exists()]
    if existing and not overwrite:
        raise SFPError(
            f"Keys already exist in {paths.enc_private.parent}. "
            "Use --force to replace them (old packages will become unreadable)."
        )

    result: Dict[str, str] = {}
    for label, priv_path, pub_path in (
        ("enc", paths.enc_private, paths.enc_public),
        ("sig", paths.sig_private, paths.sig_public),
    ):
        key = RSA.generate(bits)
        pem = key.export_key(format="PEM", passphrase=passphrase, pkcs=8, protection=PROTECTION)
        _write(priv_path, pem, private=True)
        _write(pub_path, key.publickey().export_key(format="PEM"), private=False)
        result[f"{label}_fingerprint"] = fingerprint(key)
    return result


def load_public_key(path: PathLike) -> RSA.RsaKey:
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise SFPError(f"Key file not found: {path}") from None
    try:
        return RSA.import_key(data).publickey()
    except (ValueError, IndexError, TypeError) as exc:
        raise SFPError(f"Not a valid RSA public key file: {path}") from exc


def load_private_key(path: PathLike, passphrase: str) -> RSA.RsaKey:
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise SFPError(f"Key file not found: {path}") from None
    try:
        key = RSA.import_key(data, passphrase=passphrase)
    except (ValueError, IndexError, TypeError) as exc:
        raise BadPassphraseError(
            f"Could not unlock {Path(path).name}: wrong passphrase or damaged key file."
        ) from exc
    if not key.has_private():
        raise SFPError(f"{path} does not contain a private key.")
    return key
