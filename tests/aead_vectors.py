"""Regenerate the independent digest checked in test_domain.k using python-cryptography."""
import hashlib

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def digest():
    acc = hashlib.sha256()
    for i in range(1024):
        n = i if i < 1020 else (4095, 4096, 16384, 16385)[i-1020]
        key = bytes((j*71+i*13) & 255 for j in range(32))
        nonce = i.to_bytes(12,"little")
        aad = bytes((i+j*29) & 255 for j in range(i%67))
        message = bytes((j*7+i*43) & 255 for j in range(n))
        acc.update(ChaCha20Poly1305(key).encrypt(nonce,message,aad))
    return acc.hexdigest()


if __name__ == "__main__":
    print(digest())
