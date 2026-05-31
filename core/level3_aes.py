"""
core/level3_aes.py
==================
LEVEL 3 — AES-256 Encrypted Steganography

New over Level 2:
  • Real AES-256-CBC encryption (cryptography library)
  • PBKDF2-HMAC-SHA256 key derivation with 200,000 iterations
  • Random 16-byte salt and 16-byte IV per encoding run
  • Same password → different ciphertext every time (semantic security)

Header layout (40 bytes / 320 bits):
  ┌──────────┬────────────────────┬────────────────────┬──────────┐
  │ 4 bytes  │    16 bytes        │    16 bytes        │ 4 bytes  │
  │ plainlen │  PBKDF2 salt       │  AES IV            │ cipherlen│
  └──────────┴────────────────────┴────────────────────┴──────────┘

After header: AES-256-CBC ciphertext (PKCS7 padded).
"""

import cv2
import numpy as np
import struct
import os
from .base import StegoBase, EncodeResult, DecodeResult, CapacityInfo

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class AESLSBStego(StegoBase):
    """Level 3 — AES-256-CBC encrypted LSB steganography."""

    LEVEL_NAME  = "Level 3 — AES-256 Encrypted"
    DESCRIPTION = "Military-grade AES-256 encryption with PBKDF2 key derivation."

    SALT_SIZE    = 16
    IV_SIZE      = 16
    KEY_SIZE     = 32       # AES-256
    KDF_ITER     = 200_000
    HEADER_SIZE  = 4 + SALT_SIZE + IV_SIZE + 4    # 40 bytes
    HEADER_BITS  = HEADER_SIZE * 8                 # 320 bits

    # ─────────────────────────────────────────────────────────
    # CRYPTO
    # ─────────────────────────────────────────────────────────

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm  = hashes.SHA256(),
            length     = self.KEY_SIZE,
            salt       = salt,
            iterations = self.KDF_ITER,
            backend    = default_backend(),
        )
        return kdf.derive(password.encode('utf-8'))

    def _aes_encrypt(self, plaintext: str, password: str):
        """Return (ciphertext, salt, iv)."""
        salt = os.urandom(self.SALT_SIZE)
        iv   = os.urandom(self.IV_SIZE)
        key  = self._derive_key(password, salt)

        padder    = sym_padding.PKCS7(128).padder()
        padded    = padder.update(plaintext.encode('utf-8')) + padder.finalize()

        cipher    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        enc       = cipher.encryptor()
        ciphertext= enc.update(padded) + enc.finalize()
        return ciphertext, salt, iv

    def _aes_decrypt(self, ciphertext: bytes, password: str,
                     salt: bytes, iv: bytes) -> str:
        key      = self._derive_key(password, salt)
        cipher   = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        dec      = cipher.decryptor()
        padded_pt= dec.update(ciphertext) + dec.finalize()

        try:
            unpadder  = sym_padding.PKCS7(128).unpadder()
            plaintext = unpadder.update(padded_pt) + unpadder.finalize()
            return plaintext.decode('utf-8')
        except Exception:
            raise ValueError("AES decryption failed — wrong password or corrupted data.")

    # ─────────────────────────────────────────────────────────
    # PUBLIC API
    # ─────────────────────────────────────────────────────────

    def encode(self, cover_path: str, output_path: str,
               message: str = "", password: str = "", **kwargs) -> EncodeResult:
        """AES-256 encrypt message and embed in cover image."""
        self.validate_image_path(cover_path)
        self.validate_output_is_lossless(output_path)

        if not message:
            return EncodeResult(False, message="Message cannot be empty.")
        if not password:
            return EncodeResult(False, message="Password cannot be empty.")

        image = cv2.imread(cover_path)
        if image is None:
            return EncodeResult(False, message=f"Cannot read: {cover_path}")

        flat = image.flatten().copy()

        try:
            ciphertext, salt, iv = self._aes_encrypt(message, password)
        except Exception as e:
            return EncodeResult(False, message=f"Encryption error: {e}")

        plain_len  = len(message.encode('utf-8'))
        cipher_len = len(ciphertext)

        header = (struct.pack(">I", plain_len)
                  + salt + iv
                  + struct.pack(">I", cipher_len))

        payload_bits = self.bytes_to_bits(header + ciphertext)
        total_bits   = len(payload_bits)

        if total_bits > len(flat):
            return EncodeResult(False, message="Image too small for this message.")

        for i, bit in enumerate(payload_bits):
            flat[i] = (flat[i] & 0xFE) | int(bit)

        cv2.imwrite(output_path, flat.reshape(image.shape))
        return EncodeResult(
            success        = True,
            output_path    = output_path,
            bits_used      = total_bits,
            bits_available = len(flat),
            message        = "AES-256 encoded successfully.",
            extra          = {
                "plaintext_bytes" : plain_len,
                "ciphertext_bytes": cipher_len,
                "overhead_bytes"  : self.HEADER_SIZE,
            }
        )

    def decode(self, stego_path: str, password: str = "", **kwargs) -> DecodeResult:
        """Extract and AES-256 decrypt the hidden message."""
        self.validate_image_path(stego_path)

        if not password:
            return DecodeResult(False, message="Password required.")

        image = cv2.imread(stego_path)
        if image is None:
            return DecodeResult(False, message=f"Cannot read: {stego_path}")

        flat     = image.flatten()
        all_bits = ''.join(str(b & 1) for b in flat)

        header_bytes = self.bits_to_bytes(all_bits[:self.HEADER_BITS])
        plain_len    = struct.unpack(">I", header_bytes[0:4])[0]
        salt         = header_bytes[4:20]
        iv           = header_bytes[20:36]
        cipher_len   = struct.unpack(">I", header_bytes[36:40])[0]

        end = self.HEADER_BITS + cipher_len * 8
        if end > len(all_bits):
            return DecodeResult(False, message="Corrupted or missing data.")

        cipher_bytes = self.bits_to_bytes(all_bits[self.HEADER_BITS:end])

        try:
            secret = self._aes_decrypt(cipher_bytes, password, salt, iv)
        except ValueError as e:
            return DecodeResult(False, message=str(e))

        return DecodeResult(True, secret=secret, message="AES-256 decoded successfully.")

    def capacity(self, image_path: str) -> CapacityInfo:
        self.validate_image_path(image_path)
        img = cv2.imread(image_path)
        if img is None:
            raise ValueError(f"Cannot read: {image_path}")
        h, w, c    = img.shape
        total_bytes = h * w * c
        # AES cipher adds up to 15 bytes padding overhead
        max_chars   = total_bytes - self.HEADER_SIZE - 16 - 1
        return CapacityInfo(
            image_path   = image_path,
            width=w, height=h, channels=c,
            total_pixels = h * w,
            total_bytes  = total_bytes,
            max_chars    = max(0, max_chars),
            overhead_bits= self.HEADER_BITS,
            bits_per_byte= 1,
        )