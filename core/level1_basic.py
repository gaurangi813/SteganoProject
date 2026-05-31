"""
core/level1_basic.py
====================
LEVEL 1 — Basic LSB (Least Significant Bit) Steganography

Theory:
  Every pixel channel byte is 8 bits wide.
  Bit-7 (MSB) contributes 128 to the colour; bit-0 (LSB) contributes 1.
  Flipping the LSB changes the colour by ≤1/255 — invisible to the eye.
  We use bit-0 of every byte to carry one bit of our message.

Encoding layout:
  [message bits] [delimiter bits]
  where delimiter = b"<<STEGO_END>>"  (13 bytes = 104 bits)
"""

import cv2
import numpy as np
from .base import StegoBase, EncodeResult, DecodeResult, CapacityInfo


class BasicLSB(StegoBase):
    """Level 1 — Plain LSB steganography, no encryption."""

    LEVEL_NAME  = "Level 1 — Basic LSB"
    DESCRIPTION = "Hide text in an image using Least Significant Bit technique."

    DELIMITER = b"<<STEGO_END>>"          # 13 bytes = 104 bits

    # ─────────────────────────────────────────────────────────
    # PUBLIC API
    # ─────────────────────────────────────────────────────────

    def encode(self, cover_path: str, output_path: str,
               message: str = "", **kwargs) -> EncodeResult:
        """
        Embed *message* into *cover_path* and write stego image to *output_path*.

        Steps:
          1. Load image → flatten to 1-D byte array
          2. Convert message + delimiter to binary string
          3. Overwrite LSB of successive bytes
          4. Reshape + save
        """
        self.validate_image_path(cover_path)
        self.validate_output_is_lossless(output_path)

        if not message:
            return EncodeResult(False, message="Message cannot be empty.")

        image = cv2.imread(cover_path)
        if image is None:
            return EncodeResult(False, message=f"Cannot read image: {cover_path}")

        flat = image.flatten().copy()       # mutable 1-D array

        # Build payload: message bytes + delimiter
        payload_bits = self.bytes_to_bits(message.encode('utf-8') + self.DELIMITER)
        total_bits   = len(payload_bits)

        if total_bits > len(flat):
            cap_chars = (len(flat) - len(self.DELIMITER) * 8) // 8
            return EncodeResult(
                False,
                message=f"Message too long. Max ~{cap_chars} chars for this image."
            )

        # Embed: clear LSB then write message bit
        for i, bit in enumerate(payload_bits):
            flat[i] = (flat[i] & 0b11111110) | int(bit)

        stego = flat.reshape(image.shape)
        cv2.imwrite(output_path, stego)

        return EncodeResult(
            success        = True,
            output_path    = output_path,
            bits_used      = total_bits,
            bits_available = len(flat),
            message        = "Encoded successfully.",
            extra          = {"chars_hidden": len(message)}
        )

    def decode(self, stego_path: str, **kwargs) -> DecodeResult:
        """
        Extract the hidden message from *stego_path*.

        Steps:
          1. Load stego image → flatten
          2. Collect LSBs into a binary string
          3. Decode bytes until delimiter is found
        """
        self.validate_image_path(stego_path)

        image = cv2.imread(stego_path)
        if image is None:
            return DecodeResult(False, message=f"Cannot read image: {stego_path}")

        flat = image.flatten()
        bits = ''.join(str(b & 1) for b in flat)

        # Decode character by character, check for delimiter after each byte
        buffer = bytearray()
        delim  = self.DELIMITER
        dlen   = len(delim)

        for i in range(0, len(bits) - 7, 8):
            byte_val = int(bits[i:i+8], 2)
            buffer.append(byte_val)
            # Check if last dlen bytes match the delimiter
            if len(buffer) >= dlen and bytes(buffer[-dlen:]) == delim:
                secret = bytes(buffer[:-dlen]).decode('utf-8', errors='replace')
                return DecodeResult(True, secret=secret, message="Decoded successfully.")

        return DecodeResult(False, message="No hidden message found (delimiter missing).")

    def capacity(self, image_path: str) -> CapacityInfo:
        self.validate_image_path(image_path)
        img = cv2.imread(image_path)
        if img is None:
            raise ValueError(f"Cannot read: {image_path}")
        h, w, c    = img.shape
        total_bytes = h * w * c
        overhead    = len(self.DELIMITER) * 8
        max_chars   = (total_bytes * 1 - overhead) // 8
        return CapacityInfo(
            image_path   = image_path,
            width        = w, height = h, channels = c,
            total_pixels = h * w,
            total_bytes  = total_bytes,
            max_chars    = max(0, max_chars),
            overhead_bits= overhead,
            bits_per_byte= 1,
        )