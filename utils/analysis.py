"""
utils/analysis.py
=================
Image analysis utilities:
  • Histogram comparison
  • Bit-plane visualisation
  • PSNR/MSE quality charts
  • Difference maps
All output as PIL Images or matplotlib figures for embedding in the GUI.
"""

import cv2
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
from io import BytesIO
from PIL import Image as PILImage


# ──────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────

def _fig_to_pil(fig: plt.Figure) -> PILImage.Image:
    """Render a matplotlib figure to a PIL Image."""
    buf = BytesIO()
    fig.savefig(buf, format='png', dpi=96, bbox_inches='tight',
                facecolor=fig.get_facecolor())
    buf.seek(0)
    img = PILImage.open(buf).copy()
    buf.close()
    plt.close(fig)
    return img


def _cv2_to_pil(cv2_img: np.ndarray) -> PILImage.Image:
    """Convert BGR OpenCV image to RGB PIL Image."""
    return PILImage.fromarray(cv2.cvtColor(cv2_img, cv2.COLOR_BGR2RGB))


# ──────────────────────────────────────────────────────────────
# SINGLE IMAGE ANALYSIS
# ──────────────────────────────────────────────────────────────

def plot_histogram(image_path: str, title: str = "Histogram") -> PILImage.Image:
    """
    Plot per-channel colour histogram for an image.
    Returns a PIL Image suitable for Tkinter display.
    """
    img = cv2.imread(image_path)
    if img is None:
        raise FileNotFoundError(f"Cannot read: {image_path}")

    fig, ax = plt.subplots(figsize=(7, 3.5))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#161b22")

    colors = [('#4fc3f7', 'Blue'), ('#81c784', 'Green'), ('#ef9a9a', 'Red')]
    for ch, (color, label) in enumerate(colors):
        hist = cv2.calcHist([img], [ch], None, [256], [0, 256]).flatten()
        ax.plot(hist, color=color, linewidth=1.4, label=label, alpha=0.9)

    ax.set_title(title, color='white', fontsize=11, fontweight='bold')
    ax.set_xlabel("Pixel value", color='#aaaaaa')
    ax.set_ylabel("Count", color='#aaaaaa')
    ax.tick_params(colors='#666666', labelsize=8)
    ax.legend(fontsize=8)
    for sp in ax.spines.values():
        sp.set_edgecolor('#333344')
    ax.grid(alpha=0.15, color='white')
    fig.tight_layout()
    return _fig_to_pil(fig)


def plot_bit_planes(image_path: str) -> PILImage.Image:
    """
    Display all 8 bit-planes of the blue channel of the image.
    Returns a PIL Image.
    """
    img = cv2.imread(image_path)
    if img is None:
        raise FileNotFoundError(f"Cannot read: {image_path}")

    blue = img[:, :, 0]
    fig, axes = plt.subplots(2, 4, figsize=(12, 5))
    fig.patch.set_facecolor("#0d1117")
    fig.suptitle("Bit Planes (Blue Channel — MSB=7 to LSB=0)",
                 color='white', fontsize=11, fontweight='bold')

    for bit in range(8):
        row, col = divmod(bit, 4)
        ax       = axes[row][col]
        plane    = ((blue >> bit) & 1).astype(np.uint8) * 255
        ax.imshow(plane, cmap='gray', vmin=0, vmax=255)
        ax.set_title(f"Bit {bit}  {'(MSB)' if bit==7 else '(LSB)' if bit==0 else ''}",
                     color='white', fontsize=9)
        ax.axis('off')
        ax.set_facecolor('#161b22')

    fig.tight_layout()
    return _fig_to_pil(fig)


# ──────────────────────────────────────────────────────────────
# COMPARISON ANALYSIS
# ──────────────────────────────────────────────────────────────

def plot_comparison(cover_path: str, stego_path: str,
                    recovered_path: str = None,
                    secret_path: str = None) -> PILImage.Image:
    """
    Full comparison panel:
      Row 1: Cover | Stego | Difference (×10) | [Recovered / Secret]
      Row 2: Per-channel histogram overlay for Cover vs Stego
      Row 3: Bit planes of stego image
    Returns a PIL Image.
    """
    cover = cv2.imread(cover_path)
    stego = cv2.imread(stego_path)
    if cover is None or stego is None:
        raise FileNotFoundError("Cannot read one or both images.")

    n_cols  = 4
    has_rec = recovered_path and secret_path

    fig = plt.figure(figsize=(16, 11))
    fig.patch.set_facecolor("#0d1117")
    gs  = gridspec.GridSpec(3, n_cols, figure=fig, hspace=0.45, wspace=0.35)

    # ── Row 0: Images ─────────────────────────────────────────
    def show_img(ax, bgr_img, title):
        ax.imshow(cv2.cvtColor(bgr_img, cv2.COLOR_BGR2RGB))
        ax.set_title(title, color='white', fontsize=9, fontweight='bold')
        ax.axis('off')

    show_img(fig.add_subplot(gs[0, 0]), cover, "Cover Image")
    show_img(fig.add_subplot(gs[0, 1]), stego, "Stego Image")

    # Difference map (amplified)
    diff = np.clip(
        np.abs(cover.astype(np.int16) - stego.astype(np.int16)) * 15,
        0, 255
    ).astype(np.uint8)
    show_img(fig.add_subplot(gs[0, 2]), diff, "Difference ×15")

    if has_rec:
        rec = cv2.imread(recovered_path)
        if rec is not None:
            show_img(fig.add_subplot(gs[0, 3]), rec, "Recovered Image")
    elif secret_path:
        sec = cv2.imread(secret_path)
        if sec is not None:
            show_img(fig.add_subplot(gs[0, 3]), sec, "Original Secret")

    # ── Row 1: Histogram overlay ──────────────────────────────
    ch_colors = [('#4fc3f7','Blue'), ('#81c784','Green'), ('#ef9a9a','Red')]
    for ch, (color, label) in enumerate(ch_colors):
        ax = fig.add_subplot(gs[1, ch])
        ax.set_facecolor('#161b22')
        hc = cv2.calcHist([cover], [ch], None, [256], [0,256]).flatten()
        hs = cv2.calcHist([stego], [ch], None, [256], [0,256]).flatten()
        ax.plot(hc, color=color,   linewidth=1.5, label='Cover', alpha=0.8)
        ax.plot(hs, color='white', linewidth=1.0, label='Stego', alpha=0.6,
                linestyle='--')
        ax.set_title(f"{label} Channel", color='white', fontsize=8)
        ax.tick_params(colors='#555', labelsize=7)
        ax.legend(fontsize=7, facecolor='#1a1a2e', labelcolor='white')
        for sp in ax.spines.values():
            sp.set_edgecolor('#333344')

    # MSE/PSNR annotation box
    ax_m = fig.add_subplot(gs[1, 3])
    ax_m.set_facecolor('#161b22')
    ax_m.axis('off')
    mse  = float(np.mean((cover.astype(np.float64)-stego.astype(np.float64))**2))
    psnr = 10*np.log10(255**2/mse) if mse > 0 else float('inf')
    txt  = (f"Quality Metrics\n"
            f"─────────────\n"
            f"MSE  = {mse:.4f}\n"
            f"PSNR = {psnr:.2f} dB\n\n"
            f"> 40 dB → Imperceptible\n"
            f"30-40 dB → Good\n"
            f"< 30 dB → Noticeable")
    ax_m.text(0.1, 0.5, txt, color='#00ff99', fontsize=9,
              fontfamily='monospace', va='center',
              bbox=dict(boxstyle='round,pad=0.5', facecolor='#0a2a1a',
                        edgecolor='#00ff99', alpha=0.8))

    # ── Row 2: Bit planes ─────────────────────────────────────
    blue = stego[:, :, 0]
    for bit in range(4):
        ax = fig.add_subplot(gs[2, bit])
        plane = ((blue >> bit) & 1).astype(np.uint8) * 255
        ax.imshow(plane, cmap='gray', vmin=0, vmax=255)
        lbl = 'LSB' if bit == 0 else str(bit)
        ax.set_title(f"Bit {bit} ({lbl})", color='white', fontsize=8)
        ax.axis('off')

    fig.suptitle("StegoVault — Steganography Analysis Report",
                 color='#00ccff', fontsize=13, fontweight='bold', y=0.99)
    return _fig_to_pil(fig)