"""
CS 7530 - File Encryptor/Decryptor
decrypt.py - Decrypt a .enc file using hybrid encryption (AES-256-GCM + RSA-2048)

Author: Derek Wynn

How it works (reverse of encrypt.py):
    1. Parse the .enc file to extract:
       - RSA-encrypted AES session key
       - AES nonce (12 bytes)
       - GCM authentication tag (16 bytes)
       - AES-GCM ciphertext
    2. Decrypt the AES session key using the RSA private key (RSA-OAEP)
    3. Decrypt the ciphertext using AES-256-GCM
       - GCM automatically verifies the authentication tag
       - If the file was tampered with, decryption raises an error
    4. Write the recovered plaintext to disk

Usage:
    python3 decrypt.py <encrypted_file.enc> <private_key.pem>

Example:
    python3 decrypt.py secret.pdf.enc private_key.pem
    -> produces secret.pdf.decrypted
"""

import os
import sys
import struct

from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def decrypt_file(encrypted_path: str, private_key_path: str) -> str:
    # --- Step 1: Load the RSA private key ---
    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    # --- Step 2: Parse the .enc file ---
    with open(encrypted_path, "rb") as f:
        # Read the 2-byte header to find length of the encrypted AES key
        key_len_bytes = f.read(2)
        if len(key_len_bytes) < 2:
            print("[!] Error: File is too small to be a valid .enc file.")
            sys.exit(1)
        key_len = struct.unpack(">H", key_len_bytes)[0]

        encrypted_aes_key = f.read(key_len)  # RSA-encrypted AES key
        nonce             = f.read(12)        # AES nonce (12 bytes)
        auth_tag          = f.read(16)        # GCM authentication tag (16 bytes)
        ciphertext        = f.read()          # Remaining bytes = ciphertext

    # Validate that we read expected number of bytes
    if len(nonce) != 12 or len(auth_tag) != 16:
        print("[!] Error: Malformed .enc file (unexpected file structure).")
        sys.exit(1)

    # --- Step 3: Decrypt the AES session key using RSA private key ---
    try:
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    except ValueError as e:
        print(f"[!] Error: Could not decrypt AES key. Wrong private key? ({e})")
        sys.exit(1)

    # --- Step 4: Decrypt the file contents using AES-256-GCM ---
    aesgcm = AESGCM(aes_key)
    # Re-assemble ciphertext with tag (GCM decrypt expects them concatenated)
    ciphertext_with_tag = ciphertext + auth_tag

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data=None)
    except InvalidTag:
        # This means the file was tampered with or corrupted after encryption
        print("[!] Error: Authentication tag verification FAILED.")
        print("    The file may have been tampered with or is corrupted.")
        sys.exit(1)

    # --- Step 5: Write the recovered plaintext ---
    # Remove .enc extension, add .decrypted to avoid overwriting the original
    if encrypted_path.endswith(".enc"):
        output_path = encrypted_path[:-4] + ".decrypted"
    else:
        output_path = encrypted_path + ".decrypted"

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"[+] Decryption successful!")
    print(f"    Input:    {encrypted_path}")
    print(f"    Output:   {output_path} ({len(plaintext):,} bytes)")
    print(f"    [✓] Authentication tag verified — file integrity confirmed.")
    return output_path


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 decrypt.py <encrypted_file.enc> <private_key.pem>")
        print("Example: python3 decrypt.py secret.pdf.enc private_key.pem")
        sys.exit(1)

    encrypted_path   = sys.argv[1]
    private_key_path = sys.argv[2]

    # Validate inputs
    if not os.path.isfile(encrypted_path):
        print(f"[!] Error: Encrypted file '{encrypted_path}' not found.")
        sys.exit(1)
    if not os.path.isfile(private_key_path):
        print(f"[!] Error: Private key file '{private_key_path}' not found.")
        sys.exit(1)

    decrypt_file(encrypted_path, private_key_path)


if __name__ == "__main__":
    main()
