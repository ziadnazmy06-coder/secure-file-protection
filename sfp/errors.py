"""Exception types raised by Secure File Protection."""


class SFPError(Exception):
    """Base class for every error this package raises on purpose."""


class FormatError(SFPError):
    """The file is not a valid (or is a corrupted) SFP v2 package."""


class KeyMismatchError(SFPError):
    """The supplied key is not the one the package was built for or signed by."""


class SignatureError(SFPError):
    """The RSA-PSS signature does not match: the package was altered or forged."""


class DecryptionError(SFPError):
    """Authenticated decryption failed (wrong key or tampered data)."""


class IntegrityError(SFPError):
    """The recovered file does not match the protected SHA-256 digest."""


class BadPassphraseError(SFPError):
    """A private key could not be unlocked with the given passphrase."""


class OutputExistsError(SFPError):
    """The output file already exists and overwriting was not requested."""
