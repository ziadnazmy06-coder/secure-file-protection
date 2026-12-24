# SFP v2 package format

All integers are big-endian. A package is a single binary file:

```
offset  size        field
0       4           magic            "SFP2"
4       1           version          0x02
5       4           header_len       N (max 65 536)
9       N           header           UTF-8 JSON, keys sorted, no whitespace
9+N     ...         chunks           one or more chunk records (below)
...     R           integrity_blob   RSA-OAEP ciphertext (R = RSA key size in bytes)
...     2           int_len          R
...     S           signature        RSA-PSS ciphertext (S = RSA key size in bytes)
end-2   2           sig_len          S
```

The signature covers every byte from offset 0 up to (but excluding) `signature`,
i.e. magic, header, all chunks, `integrity_blob` and `int_len`.

## Header fields

| Field | Meaning |
|---|---|
| `chunk_size` | Plaintext bytes per chunk (default 1 048 576) |
| `nonce_prefix` | base64, 4 random bytes shared by every nonce of this package |
| `meta` | base64 of `AES-GCM(file_key)` over `{"name":..., "size":...}` followed by the 16-byte tag |
| `wrapped_keys` | base64 RSA-OAEP(SHA-256) of `file_key(32) \| layer_key(32) \| des3_key(24)` |
| `recipient_fp` / `signer_fp` | SHA-256 of the DER public key, hex |
| `algorithms` | Human-readable description only |

## Chunk record

```
flag (1)  ct_len (4)  ciphertext (ct_len)  tag (16)
```

* AES-256-GCM, key = `file_key`
* nonce = `nonce_prefix (4) || chunk_index (8)`; the metadata record uses index `2^64 - 1`
* AAD = the flag byte (`0x01` for the last chunk, `0x00` otherwise)
* Every non-final chunk holds exactly `chunk_size` plaintext bytes. An empty file is one empty final chunk.

## Integrity envelope

```
digest = SHA-256(plaintext file)
layer1 = iv(8) || 3DES-CBC(des3_key, iv, PKCS7(digest))               # 48 bytes
layer2 = nonce(12) || AES-256-GCM(layer_key, nonce, aad="sfp2/integrity-chain", layer1) || tag(16)   # 76 bytes
integrity_blob = RSA-OAEP-SHA256(recipient_public_key, layer2)
```

## Decryption order

1. Parse lengths and header (all lengths are bounded).
2. Check `recipient_fp` and `signer_fp` against the supplied keys.
3. Verify the RSA-PSS signature over the signed region. **Stop on failure.**
4. Unwrap the keys, decrypt the metadata, open the integrity envelope.
5. Decrypt chunk by chunk into a temporary file, hashing the plaintext.
6. Compare the SHA-256 digests and the size; only then rename the temporary file into place.
