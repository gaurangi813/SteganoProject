"""
core/level4_image_in_image.py
==============================
LEVEL 4 — Image-in-Image Steganography (Expert)

Technique: 4-bit nibble (MSB half) embedding
  Each pixel byte has 8 bits split into two nibbles:
    Upper nibble (bits 7-4) → contributes 240 to the range — visually dominant
    Lower nibble (bits 3-0) → contributes  15 to the range — nearly invisible

  We keep the cover's upper nibble and store the secret's upper nibble in the
  cover's lower nibble.

  Encode:  stego_byte  = (cover & 0xF0) | (secret >> 4)
  Decode:  recovered   = (stego  & 0x0F) << 4

  Trade-off: secret's lower 4 bits are permanently lost,
             but visual quality of both images is preserved.

Quality Metrics computed:
  • MSE  (Mean Squared Error)
  • PSNR (Peak Signal-to-Noise Ratio)  [dB]
  • SSIM not included (requires scikit-image) — PSNR sufficient for demo
"""

import cv2
import numpy as np
import os
from .base import StegoBase, EncodeResult, DecodeResult, CapacityInfo


class ImageInImage(StegoBase):
    """Level 4 — Hide an entire image inside another image using nibble embedding."""

    LEVEL_NAME  = "Level 4 — Image in Image"
    DESCRIPTION = "Hide a full image inside another image using 4-bit nibble steganography."

    # ─────────────────────────────────────────────────────────
    # QUALITY METRICS
    # ─────────────────────────────────────────────────────────

    @staticmethod
    def compute_mse(img_a: np.ndarray, img_b: np.ndarray) -> float:
        """Mean Squared Error — lower is better."""
        return float(np.mean(
            (img_a.astype(np.float64) - img_b.astype(np.float64)) ** 2
        ))

    @staticmethod
    def compute_psnr(img_a: np.ndarray, img_b: np.ndarray) -> float:
        """
        Peak Signal-to-Noise Ratio in dB — higher is better.
        > 40 dB → virtually indistinguishable
        30-40 dB → good
        < 30 dB → noticeable
        """
        mse = ImageInImage.compute_mse(img_a, img_b)
        if mse == 0:
            return float('inf')
        return 10 * np.log10((255.0 ** 2) / mse)

    # ─────────────────────────────────────────────────────────
    # PUBLIC API
    # ─────────────────────────────────────────────────────────

    def encode(self, cover_path: str, output_path: str,
               secret_path: str = "", **kwargs) -> EncodeResult:
        """
        Embed the secret image inside the cover image.

        Parameters:
          cover_path  — path to the carrier image
          output_path — path for the stego image
          secret_path — path to the image to hide (will be resized to cover dims)
        """
        self.validate_image_path(cover_path)
        self.validate_output_is_lossless(output_path)

        if not secret_path:
            return EncodeResult(False, message="Secret image path required.")
        if not os.path.isfile(secret_path):
            return EncodeResult(False, message=f"Secret image not found: {secret_path}")

        cover  = cv2.imread(cover_path)
        secret = cv2.imread(secret_path)

        if cover is None:
            return EncodeResult(False, message=f"Cannot read cover: {cover_path}")
        if secret is None:
            return EncodeResult(False, message=f"Cannot read secret: {secret_path}")

        # Resize secret to cover dimensions
        if cover.shape != secret.shape:
            secret = cv2.resize(secret, (cover.shape[1], cover.shape[0]),
                                interpolation=cv2.INTER_AREA)

        # Embed: keep cover upper nibble, store secret upper nibble in lower nibble
        stego = (cover & np.uint8(0xF0)) | (secret >> np.uint8(4)).astype(np.uint8)

        cv2.imwrite(output_path, stego)

        mse  = self.compute_mse(cover, stego)
        psnr = self.compute_psnr(cover, stego)

        return EncodeResult(
            success        = True,
            output_path    = output_path,
            bits_used      = cover.size * 4,
            bits_available = cover.size * 8,
            message        = f"Image hidden. PSNR={psnr:.2f}dB  MSE={mse:.2f}",
            extra          = {
                "mse"       : round(mse, 4),
                "psnr"      : round(psnr, 4),
                "dimensions": f"{cover.shape[1]}×{cover.shape[0]}",
                "secret_original_size": f"{cv2.imread(secret_path).shape[1]}×{cv2.imread(secret_path).shape[0]}"
                    if cv2.imread(secret_path) is not None else "unknown",
            }
        )

    def decode(self, stego_path: str, output_path: str = "", **kwargs) -> DecodeResult:
        """
        Recover the hidden image from the stego image.

        Parameters:
          stego_path  — path to the stego image
          output_path — where to save the recovered image
        """
        self.validate_image_path(stego_path)

        stego = cv2.imread(stego_path)
        if stego is None:
            return DecodeResult(False, message=f"Cannot read: {stego_path}")

        # Extract lower nibble, shift to upper position
        recovered = ((stego & np.uint8(0x0F)) << np.uint8(4)).astype(np.uint8)

        if output_path:
            self.validate_output_is_lossless(output_path)
            cv2.imwrite(output_path, recovered)
            return DecodeResult(
                True,
                secret  = output_path,
                message = "Secret image recovered successfully.",
                extra   = {"recovered_path": output_path}
            )

        # Return as base64 PNG for GUI preview
        import base64
        _, buf = cv2.imencode('.png', recovered)
        b64    = base64.b64encode(buf.tobytes()).decode()
        return DecodeResult(
            True,
            secret  = b64,
            message = "Secret image recovered (base64 PNG).",
            extra   = {"format": "base64_png", "shape": recovered.shape}
        )

    def capacity(self, image_path: str) -> CapacityInfo:
        self.validate_image_path(image_path)
        img = cv2.imread(image_path)
        if img is None:
            raise ValueError(f"Cannot read: {image_path}")
        h, w, c = img.shape
        # 4 bits per byte → can store 4-bit representation of same-size image
        # Effectively: 1 image of equal dimensions
        return CapacityInfo(
            image_path   = image_path,
            width=w, height=h, channels=c,
            total_pixels = h * w,
            total_bytes  = h * w * c,
            max_chars    = -1,   # N/A — stores images, not text
            overhead_bits= 0,
            bits_per_byte= 4,
        )

    def get_quality_report(self, cover_path: str, stego_path: str,
                           secret_path: str = "", recovered_path: str = "") -> dict:
        """Generate a full quality comparison report."""
        cover = cv2.imread(cover_path)
        stego = cv2.imread(stego_path)

        report = {
            "cover_vs_stego": {
                "mse" : round(self.compute_mse(cover, stego), 4),
                "psnr": round(self.compute_psnr(cover, stego), 4),
            }
        }

        if secret_path and recovered_path and \
           os.path.isfile(secret_path) and os.path.isfile(recovered_path):
            secret    = cv2.imread(secret_path)
            recovered = cv2.imread(recovered_path)
            if secret.shape != recovered.shape:
                secret = cv2.resize(secret, (recovered.shape[1], recovered.shape[0]))
            report["secret_vs_recovered"] = {
                "mse" : round(self.compute_mse(secret, recovered), 4),
                "psnr": round(self.compute_psnr(secret, recovered), 4),
            }

        return report