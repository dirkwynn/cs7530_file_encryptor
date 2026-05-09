"""
CS 7530 - File Encryptor/Decryptor
keygen.py - Generate RSA-2048 key pair

Author: Derek Wynn

Usage:
    python3 keygen.py
Output:
    private_key.pem  - Keep this secret! Used for decryption.
    public_key.pem   - Share this with anyone who wants to send you encrypted files.
"""

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def generate_keys():
    # Generate RSA-2048 private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,   # Standard public exponent (e)
        key_size=2048            # 2048-bit key length (industry standard minimum)
    )

    # Derive the public key from the private key
    public_key = private_key.public_key()

    # Serialize private key to PEM format (no password protection for simplicity)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    # Serialize public key to PEM format
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Write keys to disk
    with open("private_key.pem", "wb") as f:
        f.write(private_pem)

    with open("public_key.pem", "wb") as f:
        f.write(public_pem)

    print("[+] RSA-2048 key pair generated successfully.")
    print("    private_key.pem -> Keep this secret! Used for decryption.")
    print("    public_key.pem  -> Share this with senders. Used for encryption.")

if __name__ == "__main__":
    generate_keys()
