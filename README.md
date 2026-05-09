# CS 7530 — File Encryptor/Decryptor
**Author:** Derek Wynn  
**Course:** CS 7530, Spring 2026  
**Instructor:** Dr. Manohar Raavi  

---

## Overview

A command-line hybrid file encryption tool that combines:
- **AES-256-GCM** (private-key / symmetric) — fast encryption of file contents
- **RSA-2048 with OAEP padding** (public-key / asymmetric) — secure key exchange

This mirrors how real-world systems like PGP/GPG work: a fast symmetric cipher encrypts the data, and an asymmetric cipher protects the symmetric key.

---

## Requirements

- Python 3.8+
- `cryptography` library

Install dependency:
```bash
pip3 install cryptography
```

---

## Files

| File | Description |
|---|---|
| `keygen.py` | Generate RSA-2048 key pair |
| `encrypt.py` | Encrypt any file (hybrid AES+RSA) |
| `decrypt.py` | Decrypt a `.enc` file |
| `README.md` | This file |

---

## Usage

### Step 1 — Generate keys (one time only)
```bash
python3 keygen.py
```
Produces:
- `private_key.pem` — keep this secret, used for decryption
- `public_key.pem` — share this with anyone who wants to send you encrypted files

### Step 2 — Encrypt a file
```bash
python3 encrypt.py <input_file> <public_key.pem>
```
Example:
```bash
python3 encrypt.py report.pdf public_key.pem
# Produces: report.pdf.enc
```

### Step 3 — Decrypt a file
```bash
python3 decrypt.py <encrypted_file.enc> <private_key.pem>
```
Example:
```bash
python3 decrypt.py report.pdf.enc private_key.pem
# Produces: report.pdf.decrypted
```

---

## Encrypted File Format

The `.enc` output file has the following binary layout:

```
[ 2 bytes  ] Length of RSA-encrypted AES key (big-endian unsigned short)
[ 256 bytes] RSA-OAEP encrypted AES session key
[ 12 bytes ] AES-GCM nonce (randomly generated per file)
[ 16 bytes ] AES-GCM authentication tag
[ N bytes  ] AES-256-GCM encrypted file contents
```

---

## Security Notes

- A **fresh random AES key and nonce** are generated for every encryption operation — no key reuse.
- **AES-GCM** provides authenticated encryption: decryption will fail if the ciphertext has been modified or corrupted.
- **RSA-OAEP** with SHA-256 is used (not the deprecated PKCS#1 v1.5 padding).
- The private key is stored unencrypted on disk. In production, you would protect it with a passphrase.

---

## References

1. NIST FIPS 197 — Advanced Encryption Standard (AES): https://csrc.nist.gov/publications/detail/fips/197/final
2. NIST SP 800-38D — GCM Mode: https://csrc.nist.gov/publications/detail/sp/800-38d/final
3. RFC 8017 — PKCS #1: RSA Cryptography Specifications (OAEP): https://www.rfc-editor.org/rfc/rfc8017
4. Python `cryptography` library docs: https://cryptography.io/en/latest/
5. Bellare, M., & Rogaway, P. (2004). Optimal asymmetric encryption. *Advances in Cryptology – EUROCRYPT 1994*.
