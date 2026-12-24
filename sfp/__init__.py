"""Secure File Protection v2 - authenticated file encryption with a layered integrity envelope."""
from .engine import (
    decrypt_file,
    encrypt_file,
    inspect_package,
    verify_package,
)
from .errors import (
    BadPassphraseError,
    DecryptionError,
    FormatError,
    IntegrityError,
    KeyMismatchError,
    OutputExistsError,
    SFPError,
    SignatureError,
)
from .keys import (
    fingerprint,
    generate_identity,
    identity_paths,
    load_private_key,
    load_public_key,
)

__version__ = "2.0.0"

__all__ = [
    "encrypt_file", "decrypt_file", "verify_package", "inspect_package",
    "generate_identity", "identity_paths", "load_private_key", "load_public_key", "fingerprint",
    "SFPError", "FormatError", "KeyMismatchError", "SignatureError", "DecryptionError",
    "IntegrityError", "BadPassphraseError", "OutputExistsError",
]
