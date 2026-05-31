"""
core/base.py
============
Abstract base class for all steganography levels.
Enforces a common interface: encode(), decode(), capacity().
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional
import os


# ──────────────────────────────────────────────────────────────
# RESULT DATA CLASSES
# ──────────────────────────────────────────────────────────────

@dataclass
class EncodeResult:
    """Returned by every encoder."""
    success:       bool
    output_path:   str   = ""
    bits_used:     int   = 0
    bits_available:int   = 0
    message:       str   = ""        # success/error message
    extra:         dict  = field(default_factory=dict)


@dataclass
class DecodeResult:
    """Returned by every decoder."""
    success:       bool
    secret:        str   = ""        # recovered text OR path to recovered image
    message:       str   = ""        # status message
    extra:         dict  = field(default_factory=dict)


@dataclass
class CapacityInfo:
    """Image capacity report."""
    image_path:    str
    width:         int
    height:        int
    channels:      int
    total_pixels:  int
    total_bytes:   int
    max_chars:     int
    overhead_bits: int
    bits_per_byte: int = 1           # LSB = 1, nibble = 4


# ──────────────────────────────────────────────────────────────
# ABSTRACT BASE
# ──────────────────────────────────────────────────────────────

class StegoBase(ABC):
    """
    Abstract base class for all steganography implementations.
    Every level must implement encode(), decode(), and capacity().
    """

    LEVEL_NAME:  str = "Base"
    DESCRIPTION: str = "Abstract steganography base"

    # ── Bit utilities (shared across all levels) ──────────────

    @staticmethod
    def bytes_to_bits(data: bytes) -> str:
        """Convert raw bytes to a binary string."""
        return ''.join(format(b, '08b') for b in data)

    @staticmethod
    def bits_to_bytes(bits: str) -> bytes:
        """Convert a binary string (multiple of 8) to bytes."""
        return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))

    @staticmethod
    def text_to_bits(text: str) -> str:
        """UTF-8 encode text then convert to binary string."""
        return ''.join(format(b, '08b') for b in text.encode('utf-8'))

    @staticmethod
    def bits_to_text(bits: str) -> str:
        """Convert binary string to UTF-8 text."""
        raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
        return raw.decode('utf-8')

    @staticmethod
    def validate_image_path(path: str) -> None:
        """Raise FileNotFoundError if image path does not exist."""
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Image not found: {path}")

    @staticmethod
    def validate_output_is_lossless(path: str) -> None:
        """Warn if the output extension might cause lossy compression."""
        ext = os.path.splitext(path)[1].lower()
        if ext in ('.jpg', '.jpeg'):
            raise ValueError(
                "Output must be a lossless format (PNG/BMP). "
                "JPEG compression will destroy hidden data."
            )

    # ── Abstract interface ────────────────────────────────────

    @abstractmethod
    def encode(self, cover_path: str, output_path: str, **kwargs) -> EncodeResult:
        """Embed data into the cover image and save to output_path."""
        ...

    @abstractmethod
    def decode(self, stego_path: str, **kwargs) -> DecodeResult:
        """Extract hidden data from the stego image."""
        ...

    @abstractmethod
    def capacity(self, image_path: str) -> CapacityInfo:
        """Return capacity information for the given image."""
        ...

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}: {self.LEVEL_NAME}>"