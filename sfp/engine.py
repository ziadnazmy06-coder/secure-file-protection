"""Core engine: package building, signing, verification and decryption.

Package layout (see docs/FORMAT.md for the full specification)::

    "SFP2" | version | header_len | header(JSON)
    | chunk* | integrity_blob | int_len | signature | sig_len

* Content   : AES-256-GCM, 1 MiB chunks, each chunk authenticated; the last one is flagged.
* Integrity : SHA-256(file) -> 3DES-CBC -> AES-256-GCM -> RSA-OAEP  (the "integrity envelope")
* Key wrap  : one RSA-OAEP(SHA-256) blob holding every symmetric key
* Authenticity : RSA-PSS(SHA-256) signature over every byte before the signature
"""
from __future__ import annotations

import hmac
import json
import os
import struct
import tempfile
from base64 import b64decode, b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Dict, Iterator, Optional, Tuple, Union

from Crypto.Cipher import AES, DES3, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss
from Crypto.Util.Padding import pad, unpad

from .errors import (
    DecryptionError,
    FormatError,
    IntegrityError,
    KeyMismatchError,
    OutputExistsError,
    SFPError,
    SignatureError,
)
from .keys import MIN_BITS, fingerprint

MAGIC = b"SFP2"
FORMAT_VERSION = 2
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
MAX_HEADER_SIZE = 64 * 1024
TAG_LEN = 16
KEY_BLOB_LEN = 32 + 32 + 24          # file key | integrity-layer AES key | 3DES key

_META_COUNTER = (1 << 64) - 1        # nonce counter reserved for the metadata record
_AAD_META = b"sfp2/meta"
_AAD_CHAIN = b"sfp2/integrity-chain"

PathLike = Union[str, "os.PathLike[str]"]
Progress = Optional[Callable[[int, int], None]]


# --------------------------------------------------------------------------- helpers
def _b64e(data: bytes) -> str:
    return b64encode(data).decode("ascii")


def _b64d(text: object) -> bytes:
    try:
        return b64decode(str(text).encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001 - any decoding problem means a corrupt header
        raise FormatError("Corrupt header field (invalid base64).") from exc


def _chunk_nonce(prefix: bytes, index: int) -> bytes:
    return prefix + index.to_bytes(8, "big")


def _require_public(key: RSA.RsaKey, what: str) -> None:
    if key.size_in_bits() < MIN_BITS:
        raise SFPError(f"The {what} RSA key is smaller than {MIN_BITS} bits.")


def _new_3des_key() -> bytes:
    """A random three-key 3DES key with valid parity (degenerate keys are re-rolled)."""
    while True:
        try:
            return DES3.adjust_key_parity(get_random_bytes(24))
        except ValueError:
            continue


def _safe_name(name: str) -> str:
    base = os.path.basename(name.replace("\\", "/"))
    if base in ("", ".", "..") or "\x00" in base:
        raise FormatError("The package contains an unsafe file name.")
    return base


def _read_chunks(f: BinaryIO, size: int) -> Iterator[Tuple[bytes, bool]]:
    """Yield (chunk, is_last). An empty file yields one empty final chunk."""
    cur = f.read(size)
    while True:
        nxt = f.read(size) if len(cur) == size else b""
        if not nxt:
            yield cur, True
            return
        yield cur, False
        cur = nxt


class _HashingWriter:
    """Writes to a file while hashing everything written (the signed region)."""

    def __init__(self, f: BinaryIO) -> None:
        self.f = f
        self.hash = SHA256.new()

    def write(self, data: bytes) -> None:
        self.f.write(data)
        self.hash.update(data)


# ------------------------------------------------------------- integrity envelope
def _seal_integrity(digest: bytes, des3_key: bytes, layer_key: bytes, recipient_pub: RSA.RsaKey) -> bytes:
    """SHA-256 digest -> 3DES-CBC -> AES-256-GCM -> RSA-OAEP."""
    iv = get_random_bytes(8)
    layer1 = iv + DES3.new(des3_key, DES3.MODE_CBC, iv).encrypt(pad(digest, DES3.block_size))
    nonce = get_random_bytes(12)
    gcm = AES.new(layer_key, AES.MODE_GCM, nonce=nonce)
    gcm.update(_AAD_CHAIN)
    ct, tag = gcm.encrypt_and_digest(layer1)
    layer2 = nonce + ct + tag
    return PKCS1_OAEP.new(recipient_pub, hashAlgo=SHA256).encrypt(layer2)


def _open_integrity(blob: bytes, des3_key: bytes, layer_key: bytes, recipient_priv: RSA.RsaKey) -> bytes:
    try:
        layer2 = PKCS1_OAEP.new(recipient_priv, hashAlgo=SHA256).decrypt(blob)
        if len(layer2) < 12 + TAG_LEN + 16:
            raise ValueError("short")
        nonce, ct, tag = layer2[:12], layer2[12:-TAG_LEN], layer2[-TAG_LEN:]
        gcm = AES.new(layer_key, AES.MODE_GCM, nonce=nonce)
        gcm.update(_AAD_CHAIN)
        layer1 = gcm.decrypt_and_verify(ct, tag)
        iv, ct3 = layer1[:8], layer1[8:]
        digest = unpad(DES3.new(des3_key, DES3.MODE_CBC, iv).decrypt(ct3), DES3.block_size)
    except ValueError as exc:
        raise DecryptionError("The integrity envelope could not be opened (wrong key or altered data).") from exc
    if len(digest) != 32:
        raise DecryptionError("The integrity envelope holds a malformed digest.")
    return digest


# ----------------------------------------------------------------------- encryption
def encrypt_file(
    src: PathLike,
    dst: PathLike,
    recipient_pub: RSA.RsaKey,
    signer_priv: RSA.RsaKey,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overwrite: bool = False,
    progress: Progress = None,
) -> Path:
    """Encrypt ``src`` for ``recipient_pub`` and sign the result with ``signer_priv``."""
    src, dst = Path(src), Path(dst)
    if not src.is_file():
        raise SFPError(f"Input is not a file: {src}")
    if src.resolve() == dst.resolve():
        raise SFPError("The output path must differ from the input path.")
    if dst.exists() and not overwrite:
        raise OutputExistsError(f"{dst} already exists (use overwrite / --force).")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be between 1 and {MAX_CHUNK_SIZE} bytes.")
    _require_public(recipient_pub, "recipient")
    if not signer_priv.has_private():
        raise SFPError("The signing key must be a private key.")

    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dst.parent, prefix=".sfp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as fin:
            _write_package(out, fin, src.name, src.stat().st_size, recipient_pub, signer_priv, chunk_size, progress)
        os.replace(tmp, dst)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return dst


def _write_package(
    out: BinaryIO,
    fin: BinaryIO,
    name: str,
    size: int,
    recipient_pub: RSA.RsaKey,
    signer_priv: RSA.RsaKey,
    chunk_size: int,
    progress: Progress,
) -> None:
    file_key = get_random_bytes(32)
    layer_key = get_random_bytes(32)
    des3_key = _new_3des_key()
    prefix = get_random_bytes(4)
    oaep = PKCS1_OAEP.new(recipient_pub, hashAlgo=SHA256)

    # The file name and size are encrypted too, so the package does not leak them.
    meta = json.dumps({"name": name, "size": size}, ensure_ascii=False).encode("utf-8")
    gcm = AES.new(file_key, AES.MODE_GCM, nonce=_chunk_nonce(prefix, _META_COUNTER))
    gcm.update(_AAD_META)
    meta_ct, meta_tag = gcm.encrypt_and_digest(meta)

    header = {
        "algorithms": {
            "content": "AES-256-GCM (chunked)",
            "integrity_chain": ["SHA-256", "3DES-CBC", "AES-256-GCM", "RSA-OAEP-SHA256"],
            "key_wrap": "RSA-OAEP-SHA256",
            "signature": "RSA-PSS-SHA256",
        },
        "chunk_size": chunk_size,
        "meta": _b64e(meta_ct + meta_tag),
        "nonce_prefix": _b64e(prefix),
        "recipient_fp": fingerprint(recipient_pub),
        "signer_fp": fingerprint(signer_priv),
        "wrapped_keys": _b64e(oaep.encrypt(file_key + layer_key + des3_key)),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

    w = _HashingWriter(out)
    w.write(MAGIC + bytes([FORMAT_VERSION]) + struct.pack(">I", len(header_bytes)) + header_bytes)

    sha = SHA256.new()
    index = done = 0
    for chunk, last in _read_chunks(fin, chunk_size):
        sha.update(chunk)
        gcm = AES.new(file_key, AES.MODE_GCM, nonce=_chunk_nonce(prefix, index))
        flag = b"\x01" if last else b"\x00"
        gcm.update(flag)
        ct, tag = gcm.encrypt_and_digest(chunk)
        w.write(flag + struct.pack(">I", len(ct)) + ct + tag)
        index += 1
        done += len(chunk)
        if progress:
            progress(done, size)
    if done != size:
        raise SFPError("The input file changed while it was being encrypted.")

    blob = _seal_integrity(sha.digest(), des3_key, layer_key, recipient_pub)
    w.write(blob + struct.pack(">H", len(blob)))

    signature = pss.new(signer_priv).sign(w.hash)
    out.write(signature + struct.pack(">H", len(signature)))


# ------------------------------------------------------------------------- parsing
@dataclass
class _Parsed:
    header: Dict[str, object]
    body_start: int
    int_start: int
    sig_start: int
    signature: bytes
    integrity_blob: bytes
    file_size: int


_REQUIRED_HEADER = ("chunk_size", "meta", "nonce_prefix", "recipient_fp", "signer_fp", "wrapped_keys")


def _parse(f: BinaryIO, size: int) -> _Parsed:
    try:
        return _parse_unchecked(f, size)
    except (struct.error, IndexError) as exc:
        raise FormatError("The file is truncated or corrupted.") from exc


def _parse_unchecked(f: BinaryIO, size: int) -> _Parsed:
    if size < 4 + 1 + 4 + 2 + 2:
        raise FormatError("The file is too small to be an SFP package.")
    f.seek(0)
    if f.read(4) != MAGIC:
        raise FormatError("Not an SFP v2 package (bad magic bytes).")
    version = f.read(1)[0]
    if version != FORMAT_VERSION:
        raise FormatError(f"Unsupported package version {version} (this tool reads version {FORMAT_VERSION}).")
    (hlen,) = struct.unpack(">I", f.read(4))
    if hlen == 0 or hlen > MAX_HEADER_SIZE or 9 + hlen + 4 > size:
        raise FormatError("Invalid header length.")
    try:
        header = json.loads(f.read(hlen).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FormatError("The package header is not valid JSON.") from exc
    if not isinstance(header, dict) or any(k not in header for k in _REQUIRED_HEADER):
        raise FormatError("The package header is missing required fields.")
    cs = header["chunk_size"]
    if not isinstance(cs, int) or isinstance(cs, bool) or not 1 <= cs <= MAX_CHUNK_SIZE:
        raise FormatError("The package header has an invalid chunk size.")
    if len(_b64d(header["nonce_prefix"])) != 4:
        raise FormatError("The package header has an invalid nonce prefix.")

    body_start = 9 + hlen
    f.seek(size - 2)
    (sig_len,) = struct.unpack(">H", f.read(2))
    sig_start = size - 2 - sig_len
    if not 64 <= sig_len <= 1024 or sig_start < body_start + 2:
        raise FormatError("Invalid signature length.")
    f.seek(sig_start)
    signature = f.read(sig_len)
    f.seek(sig_start - 2)
    (int_len,) = struct.unpack(">H", f.read(2))
    int_start = sig_start - 2 - int_len
    if int_len == 0 or int_start < body_start:
        raise FormatError("Invalid integrity-envelope length.")
    f.seek(int_start)
    return _Parsed(header, body_start, int_start, sig_start, signature, f.read(int_len), size)


def _check_fingerprints(header: Dict[str, object], recipient_pub: Optional[RSA.RsaKey], signer_pub: RSA.RsaKey) -> None:
    if recipient_pub is not None and header["recipient_fp"] != fingerprint(recipient_pub):
        raise KeyMismatchError(
            "This package was encrypted for a different recipient key than the one you supplied."
        )
    if header["signer_fp"] != fingerprint(signer_pub):
        raise KeyMismatchError(
            "This package was signed by a different key than the sender key you supplied. "
            "Check that you have the right sender public key."
        )


def _verify_signature(f: BinaryIO, parsed: _Parsed, signer_pub: RSA.RsaKey) -> None:
    h = SHA256.new()
    f.seek(0)
    remaining = parsed.sig_start
    while remaining:
        block = f.read(min(1 << 20, remaining))
        if not block:
            raise FormatError("Unexpected end of file while verifying the signature.")
        h.update(block)
        remaining -= len(block)
    try:
        pss.new(signer_pub).verify(h, parsed.signature)
    except (ValueError, TypeError) as exc:
        raise SignatureError("Signature check FAILED: the package was modified or was not signed by this key.") from exc


def _header_info(parsed: _Parsed) -> Dict[str, object]:
    info = {k: v for k, v in parsed.header.items() if k not in ("wrapped_keys", "meta", "nonce_prefix")}
    info["format_version"] = FORMAT_VERSION
    info["package_size"] = parsed.file_size
    return info


# ------------------------------------------------------------------- public readers
def inspect_package(package: PathLike) -> Dict[str, object]:
    """Return the public header fields. Nothing is verified or decrypted."""
    package = Path(package)
    with open(package, "rb") as f:
        parsed = _parse(f, package.stat().st_size)
    return _header_info(parsed)


def verify_package(package: PathLike, signer_pub: RSA.RsaKey) -> Dict[str, object]:
    """Check the signature only. No decryption key is needed. Raises on failure."""
    package = Path(package)
    with open(package, "rb") as f:
        parsed = _parse(f, package.stat().st_size)
        _check_fingerprints(parsed.header, None, signer_pub)
        _verify_signature(f, parsed, signer_pub)
    return _header_info(parsed)


# ----------------------------------------------------------------------- decryption
def decrypt_file(
    package: PathLike,
    out_dir: PathLike,
    recipient_priv: RSA.RsaKey,
    signer_pub: RSA.RsaKey,
    *,
    overwrite: bool = False,
    progress: Progress = None,
) -> Path:
    """Verify, decrypt and integrity-check a package. Returns the recovered file's path.

    The signature is verified BEFORE any decryption. Plaintext is written to a
    temporary file and only moved into place after every check has passed.
    """
    package, out_dir = Path(package), Path(out_dir)
    if not recipient_priv.has_private():
        raise SFPError("The recipient key must be a private key.")

    with open(package, "rb") as f:
        parsed = _parse(f, package.stat().st_size)
        header = parsed.header
        _check_fingerprints(header, recipient_priv.publickey(), signer_pub)
        _verify_signature(f, parsed, signer_pub)

        oaep = PKCS1_OAEP.new(recipient_priv, hashAlgo=SHA256)
        try:
            blob = oaep.decrypt(_b64d(header["wrapped_keys"]))
        except ValueError as exc:
            raise DecryptionError("The content keys could not be unwrapped.") from exc
        if len(blob) != KEY_BLOB_LEN:
            raise DecryptionError("The wrapped key blob has the wrong length.")
        file_key, layer_key, des3_key = blob[:32], blob[32:64], blob[64:]
        prefix = _b64d(header["nonce_prefix"])

        name, expected_size = _decrypt_meta(header, file_key, prefix)
        expected_digest = _open_integrity(parsed.integrity_blob, des3_key, layer_key, recipient_priv)

        out_dir.mkdir(parents=True, exist_ok=True)
        final = out_dir / name
        if final.exists() and not overwrite:
            raise OutputExistsError(f"{final} already exists (use overwrite / --force).")

        fd, tmp = tempfile.mkstemp(dir=out_dir, prefix=".sfp-", suffix=".part")
        try:
            with os.fdopen(fd, "wb") as out:
                digest, written = _decrypt_body(f, parsed, file_key, prefix, out, expected_size, progress)
            if written != expected_size:
                raise IntegrityError("The recovered file has a different size than recorded.")
            if not hmac.compare_digest(digest, expected_digest):
                raise IntegrityError("SHA-256 mismatch: the recovered file is NOT the file that was protected.")
            os.replace(tmp, final)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    return final


def _decrypt_meta(header: Dict[str, object], file_key: bytes, prefix: bytes) -> Tuple[str, int]:
    raw = _b64d(header["meta"])
    if len(raw) < TAG_LEN + 2:
        raise FormatError("The metadata record is too short.")
    gcm = AES.new(file_key, AES.MODE_GCM, nonce=_chunk_nonce(prefix, _META_COUNTER))
    gcm.update(_AAD_META)
    try:
        data = gcm.decrypt_and_verify(raw[:-TAG_LEN], raw[-TAG_LEN:])
    except ValueError as exc:
        raise DecryptionError("The metadata record failed authentication.") from exc
    try:
        meta = json.loads(data.decode("utf-8"))
        name, size = _safe_name(str(meta["name"])), int(meta["size"])
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise FormatError("The metadata record is malformed.") from exc
    if size < 0:
        raise FormatError("The metadata record has a negative size.")
    return name, size


def _decrypt_body(
    f: BinaryIO,
    parsed: _Parsed,
    file_key: bytes,
    prefix: bytes,
    out: BinaryIO,
    total: int,
    progress: Progress,
) -> Tuple[bytes, int]:
    chunk_size = int(parsed.header["chunk_size"])  # validated in _parse
    f.seek(parsed.body_start)
    pos = parsed.body_start
    sha = SHA256.new()
    index = written = 0
    while True:
        if pos + 5 > parsed.int_start:
            raise FormatError("The package body is truncated (no final chunk).")
        flag = f.read(1)[0]
        (ct_len,) = struct.unpack(">I", f.read(4))
        if flag not in (0, 1) or ct_len > chunk_size or (flag == 0 and ct_len != chunk_size):
            raise FormatError("A chunk header is corrupt.")
        end = pos + 5 + ct_len + TAG_LEN
        if end > parsed.int_start:
            raise FormatError("A chunk runs past the end of the package body.")
        ct, tag = f.read(ct_len), f.read(TAG_LEN)
        gcm = AES.new(file_key, AES.MODE_GCM, nonce=_chunk_nonce(prefix, index))
        gcm.update(bytes([flag]))
        try:
            plain = gcm.decrypt_and_verify(ct, tag)
        except ValueError as exc:
            raise DecryptionError(f"Chunk {index} failed authentication (altered data or wrong key).") from exc
        out.write(plain)
        sha.update(plain)
        written += len(plain)
        pos, index = end, index + 1
        if progress:
            progress(written, total)
        if flag == 1:
            if pos != parsed.int_start:
                raise FormatError("Unexpected data after the final chunk.")
            return sha.digest(), written
        if pos == parsed.int_start:
            raise FormatError("The package body is truncated (final chunk missing).")
