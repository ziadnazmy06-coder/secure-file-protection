# Security Policy

Secure File Protection v2 is a portfolio and educational cryptography project. It has **not** been independently audited, so it should not be relied upon for high-stakes secrets or production security workflows.

## Supported Versions

| Version | Supported |
| --- | --- |
| 2.x | Yes |
| 1.x | No (superseded; see the v1 → v2 audit table in [README.md](README.md#from-coursework-to-v2-what-the-audit-found)) |

## Known Limitations

Before reporting an issue, please review the documented design limits in [README.md](README.md#limitations):

- No forward secrecy if a recipient's private key is compromised
- Approximate plaintext size is visible from the package size
- Recipient and signer public key fingerprints are visible in the header
- Key trust requires out-of-band fingerprint verification
- RSA is not post-quantum secure
- The 3DES layer in the integrity envelope is retained for legacy/educational completeness alongside AES-256-GCM and RSA-PSS

## Reporting a Vulnerability

If you find a cryptographic flaw, parsing bug, or unsafe behavior:

1. Avoid posting sensitive details publicly before a fix is available.
2. Open a private security advisory through GitHub's **Security → Advisories → Report a vulnerability** page (if enabled on the repository), or contact the maintainer with reproduction steps and affected version.
3. Include a minimal example or test case if possible.
