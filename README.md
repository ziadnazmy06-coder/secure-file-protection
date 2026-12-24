# Secure File Protection v2

Authenticated file encryption for the command line (and as a Python library): **AES-256-GCM** for the content,
**RSA-OAEP** key wrapping, **RSA-PSS** signatures, and a layered **SHA-256 → 3DES → AES → RSA** integrity envelope.

Started as a university cryptography project, then audited and rebuilt: the
[v1 → v2 changes](#from-coursework-to-v2-what-the-audit-found) section lists every weakness found and how it was fixed.

![tests](https://github.com/ziadnazmy06-coder/secure-file-protection/actions/workflows/tests.yml/badge.svg)

## Features

- Works on **any file type** (`.txt`, `.docx`, `.pptx`, images, archives, ...): files are handled as raw bytes
- **Streams in 1 MiB chunks**, so memory use does not grow with file size
- **Verify-then-decrypt:** the signature is checked before any plaintext is produced; plaintext goes to a temporary file and is only moved into place after every check passes
- **Authenticity, not just secrecy:** packages are signed, and the signer's key fingerprint is checked on decryption
- **Private keys are passphrase-protected** on disk (PKCS#8, scrypt + AES-256) and stored outside the project folder
- File **name and size are encrypted** inside the package
- A **desktop window** (Tkinter) as well as the command line: same engine, never freezes on big files
- Detects tampering, truncation, reordering, wrong keys and forged packages (see the [test suite](tests/))

## Quick start

```bash
pip install -r requirements.txt        # or: pip install -e .   (adds the `sfp` command)

python -m sfp keygen                   # once: creates your encryption + signing key pairs
python -m sfp encrypt report.docx      # -> report.docx.sfp  (encrypted and signed)
python -m sfp verify  report.docx.sfp  # check the signature only, no decryption key needed
python -m sfp decrypt report.docx.sfp  # -> ./recovered/report.docx
```

Sending a file to someone else: exchange the two **public** files (`enc_public.pem`, `sig_public.pem`),
then compare the key fingerprints over a channel you trust (a call, in person).

```bash
python -m sfp encrypt contract.pdf --recipient bob_enc_public.pem            # signed with YOUR signing key
python -m sfp decrypt contract.pdf.sfp --sender alice_sig_public.pem         # Bob verifies it came from Alice
```

Other commands: `python -m sfp inspect FILE.sfp` (show the public header), `python -m sfp --help`.
Exit code `3` means the package was **rejected** (bad signature, failed authentication, hash mismatch or invalid format).
For scripts and CI the passphrase can be supplied through the `SFP_PASSPHRASE` environment variable.

## Desktop window

On Windows you can download the standalone `Secure File Protection.exe` from the
[latest release](https://github.com/ziadnazmy06-coder/secure-file-protection/releases/latest) (no Python required),
or run from source:

```bash
python -m sfp gui        # or, after `pip install -e .`:  sfp gui
```

Three tabs: **Encrypt**, **Decrypt & Verify** (with a verify-only button) and **Keys**. Passphrases are asked for
each time and never stored. A green banner means every check passed; a red one means the package was rejected and
nothing was written to disk.

<p>
<img src="docs/screenshots/2-encrypt.png" width="450" alt="Encrypting and signing a file">
<img src="docs/screenshots/4-tampered-rejected.png" width="450" alt="A tampered package is rejected">
</p>

<details>
<summary>More screenshots (Keys tab &amp; verified decryption)</summary>
<p>
<img src="docs/screenshots/1-keys.png" width="450" alt="Managing encryption and signing keys">
<img src="docs/screenshots/3-decrypt-verified.png" width="450" alt="Verified decryption result">
</p>
</details>

## How it works

```mermaid
flowchart LR
    F["File (any type)"] --> C["AES-256-GCM, 1 MiB chunks"]
    F --> H["SHA-256 digest"]
    H --> D["3DES-CBC"] --> A["AES-256-GCM"] --> R["RSA-OAEP"] --> I["Integrity envelope"]
    K["Fresh random keys per file"] -.->|"wrapped with RSA-OAEP"| W["Wrapped keys"]
    C --> P[("package.sfp")]
    I --> P
    W --> P
    P --> S["RSA-PSS signature over everything"]
```

Decryption runs in the safe order: **verify signature → unwrap keys → open integrity envelope →
decrypt chunk by chunk to a temp file → compare SHA-256 → move into place.** The binary layout is in
[docs/FORMAT.md](docs/FORMAT.md).

### What each mechanism guarantees

| Goal | Mechanism |
|---|---|
| Confidentiality | AES-256-GCM with a fresh random key per file; keys wrapped with RSA-OAEP (SHA-256) |
| Per-chunk integrity, no reordering or truncation | GCM tag per chunk, nonce counter, "final chunk" flag authenticated as AAD |
| Authenticity (who made it) | RSA-PSS signature over the whole package, verified before decryption |
| End-to-end digest check | SHA-256 → 3DES → AES → RSA envelope, compared with the recovered file's hash |
| Key protection at rest | Private keys encrypted with a passphrase (scrypt + AES-256), mode `0600` |
| Metadata | File name and size encrypted with the file key |

### About the integrity envelope

GCM tags and the signature already protect integrity, so the SHA-256 → 3DES → AES → RSA chain is
redundant in practice. It is kept as defence in depth (an independent plaintext digest that is checked after
decryption) and because it is the design the original coursework required.

### Why 3DES, and why it is not used for the content

3DES replaces single DES in the envelope. It only encrypts one 32-byte digest under a one-time key, so the
well-known weakness of its 64-bit blocks (the Sweet32 birthday attack needs gigabytes of data under one key) is
irrelevant here. It is still a **legacy** algorithm: NIST
[disallowed three-key TDEA for new encryption after 31 December 2023](https://csrc.nist.gov/News/2023/nist-to-withdraw-sp-800-67-rev-2)
and only permits it for decrypting old data. That is why the file content itself uses AES-256-GCM, and why the 3DES
layer should be read as a deliberate legacy/educational layer, not a recommendation.

## From coursework to v2: what the audit found

| v1 (course project) | Problem | v2 |
|---|---|---|
| ECB mode on the hash layers | Deterministic, no randomisation | Random IVs / GCM everywhere |
| Single DES (56-bit key) | Brute-forceable | 3DES in the envelope; AES-256-GCM for content |
| No signature | Anyone with the recipient's public key could build a "valid" package with their own file and matching hash | RSA-PSS signature + signer fingerprint check |
| Private key stored as plain PEM | Theft of the file = total compromise | Passphrase-protected PKCS#8, outside the repo |
| Whole file loaded in memory | Large files fail | Streaming 1 MiB chunks |
| JSON package with the file name in clear | Metadata leak | Binary, versioned format; name and size encrypted |
| Hash compared after decryption only | Unauthenticated data was already decrypted and written | Signature verified first; plaintext committed only after all checks |
| RSA-OAEP with SHA-1 (library default) | Outdated hash | OAEP with SHA-256 |
| Keys saved next to the code | Easy to commit by accident | `~/.sfp/keys` (override with `SFP_KEYS_DIR`) |

## Limitations

This is a portfolio and learning project. It has **not** been independently audited, so do not rely on it for
high-stakes secrets. Known limits:

- **No forward secrecy:** if a recipient's private key leaks, past packages addressed to it can be decrypted.
- **Sizes are approximately visible:** the package size reveals the file size to within a chunk.
- **The signer and recipient key fingerprints are visible** in the header (they are not secret).
- **Key trust is on you:** a signature only proves "made by the holder of this key". Verify fingerprints out of band.
- RSA is not post-quantum secure.
- Passphrase strength matters: the private keys are only as safe as the passphrase protecting them.

## Python API

```python
from sfp import encrypt_file, decrypt_file, load_public_key, load_private_key, identity_paths

p = identity_paths()                                         # ~/.sfp/keys
recipient = load_public_key(p.enc_public)
signer = load_private_key(p.sig_private, "your passphrase")
encrypt_file("report.docx", "report.docx.sfp", recipient, signer)

enc_key = load_private_key(p.enc_private, "your passphrase")
decrypt_file("report.docx.sfp", "recovered/", enc_key, load_public_key(p.sig_public))
```

Errors derive from `sfp.SFPError`: `SignatureError`, `DecryptionError`, `IntegrityError`, `KeyMismatchError`, ...

## Development

```bash
pip install -e ".[dev]"
pytest
```

The tests cover round trips at chunk boundaries, tampering (header, body, truncation), forged packages,
wrong keys and passphrases, path-traversal file names, overwrite protection, the 3DES key generator,
the CLI end to end, and the window itself (driven programmatically under a virtual display).

```
sfp/
  engine.py   package format, encryption, signing, verification, decryption
  keys.py     RSA identity generation, passphrase-protected key files
  cli.py      command-line interface
  gui.py      Tkinter desktop window
  errors.py   exception types
tests/        pytest suite (window tests need a display; they skip themselves without one)
docs/screenshots/   images used in this README
docs/FORMAT.md   binary format specification
```

## Authors

- **Ziad Mohamed Nazmy** — [@ziadnazmy06-coder](https://github.com/ziadnazmy06-coder)
- **Shahd Saber Ali** — [@Shahd-Saber-Ali](https://github.com/Shahd-Saber-Ali)

## License

MIT, see [LICENSE](LICENSE).
