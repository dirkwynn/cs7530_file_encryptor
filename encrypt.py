"""
CS 7530 - File Encryptor/Decryptor
encrypt.py - Encrypt a file using hybrid encryption (AES-256-GCM + RSA-2048)

Author: Derek Wynn

How it works (hybrid encryption scheme):
    1. Generate a random 256-bit AES session key and 96-bit nonce
    2. Encrypt the file contents using AES-256-GCM (symmetric, fast)
       - GCM mode also produces an authentication tag to detect tampering
    3. Encrypt the AES session key using RSA-OAEP with the recipient's public key
       - Only the holder of the private key can recover the AES key
    4. Write output file with format:
       [2 bytes: len of encrypted AES key]
       [N bytes: RSA-encrypted AES key]
       [12 bytes: AES nonce]
       [16 bytes: GCM authentication tag]
       [remaining: AES-GCM ciphertext]

Usage:
    python3 encrypt.py <input_file> <public_key.pem>

Example:
    python3 encrypt.py secret.pdf public_key.pem
    -> produces secret.pdf.enc
"""

import os
import sys
import struct

from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_file(input_path: str, public_key_path: str) -> str:
    # --- Step 1: Load the recipient's RSA public key ---
    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    # --- Step 2: Generate a random AES-256 session key and nonce ---
    aes_key = os.urandom(32)   # 256 bits = 32 bytes
    nonce   = os.urandom(12)   # 96 bits = 12 bytes (GCM standard nonce size)

    # --- Step 3: Read the plaintext file ---
    with open(input_path, "rb") as f:
        plaintext = f.read()

    # --- Step 4: Encrypt file contents with AES-256-GCM ---
    aesgcm = AESGCM(aes_key)
    # aesgcm.encrypt returns ciphertext + 16-byte authentication tag appended
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    # Split ciphertext and tag (tag is last 16 bytes)
    ciphertext = ciphertext_with_tag[:-16]
    auth_tag   = ciphertext_with_tag[-16:]

    # --- Step 5: Encrypt the AES session key with RSA-OAEP ---
    # OAEP (Optimal Asymmetric Encryption Padding) is the secure RSA padding scheme
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # --- Step 6: Write the .enc output file ---
    output_path = input_path + ".enc"
    with open(output_path, "wb") as f:
        # Header: 2-byte unsigned short storing length of RSA-encrypted key
        f.write(struct.pack(">H", len(encrypted_aes_key)))
        f.write(encrypted_aes_key)   # RSA-encrypted AES key (256 bytes for RSA-2048)
        f.write(nonce)               # 12-byte AES nonce
        f.write(auth_tag)            # 16-byte GCM authentication tag
        f.write(ciphertext)          # Encrypted file contents

    print(f"[+] Encryption successful!")
    print(f"    Input:    {input_path} ({len(plaintext):,} bytes)")
    print(f"    Output:   {output_path} ({os.path.getsize(output_path):,} bytes)")
    return output_path


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 encrypt.py <input_file> <public_key.pem>")
        print("Example: python3 encrypt.py secret.pdf public_key.pem")
        sys.exit(1)

    input_path      = sys.argv[1]
    public_key_path = sys.argv[2]

    # Validate inputs
    if not os.path.isfile(input_path):
        print(f"[!] Error: Input file '{input_path}' not found.")
        sys.exit(1)
    if not os.path.isfile(public_key_path):
        print(f"[!] Error: Public key file '{public_key_path}' not found.")
        sys.exit(1)

    encrypt_file(input_path, public_key_path)


if __name__ == "__main__":
    main()
