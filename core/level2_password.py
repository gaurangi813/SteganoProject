"""
core/level2_password.py
=======================
LEVEL 2 — Password-Protected Steganography

New over Level 1:
  • XOR cipher with password-derived key
  • SHA-256 hash of password stored in header for verification
  • Structured header: [4B msg_len] [32B sha256_hash] = 36 bytes = 288 bits

Header layout (36 bytes):
  ┌──────────────┬──────────────────────────────────────────────┐
  │  4 bytes     │  32 bytes                                     │
  │  msg_len     │  SHA-256(password)                            │
  └──────────────┴──────────────────────────────────────────────┘

After header: XOR-encrypted message bytes.
"""

import cv2
import numpy as np
import hashlib
import struct
from .base import StegoBase, EncodeResult, DecodeResult, CapacityInfo


class PasswordLSB(StegoBase):
    """Level 2 — LSB steganography with XOR encryption and password verification."""

    LEVEL_NAME  = "Level 2 — Password Protected"
    DESCRIPTION = "XOR-encrypted steganography with SHA-256 password verification."

    HASH_SIZE   = 32    # SHA-256 = 32 bytes
    LEN_SIZE    = 4     # uint32 = 4 bytes
    HEADER_SIZE = LEN_SIZE + HASH_SIZE    # 36 bytes
    HEADER_BITS = HEADER_SIZE * 8         # 288 bits

    # ─────────────────────────────────────────────────────────
    # CRYPTO HELPERS
    # ─────────────────────────────────────────────────────────

    def _hash_password(self, password: str) -> bytes:
        """Return SHA-256 digest of the password."""
        return hashlib.sha256(password.encode('utf-8')).digest()

    def _xor_encrypt(self, data: bytes, password: str) -> bytes:
        """XOR each byte with the cycling password key."""
        key    = password.encode('utf-8')
        klen   = len(key)
        return bytes(b ^ key[i % klen] for i, b in enumerate(data))

    def _xor_decrypt(self, data: bytes, password: str) -> bytes:
        """XOR decryption is identical to encryption (XOR is its own inverse)."""
        return self._xor_encrypt(data, password)

    # ─────────────────────────────────────────────────────────
    # PUBLIC API
    # ─────────────────────────────────────────────────────────

    def encode(self, cover_path: str, output_path: str,
               message: str = "", password: str = "", **kwargs) -> EncodeResult:
        """Encrypt message with XOR, embed with 36-byte header in cover image."""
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

        # Encrypt message
        cipher_bytes = self._xor_encrypt(message.encode('utf-8'), password)
        msg_len      = len(cipher_bytes)

        # Build header: [4B length][32B sha256 hash]
        header = struct.pack(">I", msg_len) + self._hash_password(password)

        payload_bits = self.bytes_to_bits(header + cipher_bytes)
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
            message        = "Encoded and protected successfully.",
            extra          = {"encrypted_bytes": msg_len}
        )

    def decode(self, stego_path: str, password: str = "", **kwargs) -> DecodeResult:
        """Verify password hash, then XOR-decrypt the hidden message."""
        self.validate_image_path(stego_path)

        if not password:
            return DecodeResult(False, message="Password required.")

        image = cv2.imread(stego_path)
        if image is None:
            return DecodeResult(False, message=f"Cannot read: {stego_path}")

        flat     = image.flatten()
        all_bits = ''.join(str(b & 1) for b in flat)

        # Read header
        header_bytes = self.bits_to_bytes(all_bits[:self.HEADER_BITS])
        stored_len   = struct.unpack(">I", header_bytes[:4])[0]
        stored_hash  = header_bytes[4:36]

        # Verify password
        if self._hash_password(password) != stored_hash:
            return DecodeResult(False, message="❌ Wrong password. Access denied.")

        # Extract and decrypt
        start = self.HEADER_BITS
        end   = start + stored_len * 8
        if end > len(all_bits):
            return DecodeResult(False, message="Corrupted image — not enough data.")

        cipher_bytes = self.bits_to_bytes(all_bits[start:end])
        plain_bytes  = self._xor_decrypt(cipher_bytes, password)

        try:
            secret = plain_bytes.decode('utf-8')
        except UnicodeDecodeError:
            return DecodeResult(False, message="Decryption failed — wrong password?")

        return DecodeResult(True, secret=secret, message="Decoded successfully.")

    def capacity(self, image_path: str) -> CapacityInfo:
        self.validate_image_path(image_path)
        img = cv2.imread(image_path)
        if img is None:
            raise ValueError(f"Cannot read: {image_path}")
        h, w, c     = img.shape
        total_bytes  = h * w * c
        max_chars    = (total_bytes - self.HEADER_SIZE) - 1
        return CapacityInfo(
            image_path   = image_path,
            width=w, height=h, channels=c,
            total_pixels = h * w,
            total_bytes  = total_bytes,
            max_chars    = max(0, max_chars),
            overhead_bits= self.HEADER_BITS,
            bits_per_byte= 1,
        )