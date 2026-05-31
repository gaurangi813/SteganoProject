"""
gui/app.py
==========
StegoVault — Main Tkinter GUI Application

Architecture:
  StegoVaultApp         — Root window, navigation, theme
  ├─ DashboardFrame     — Landing screen with feature overview
  ├─ Level1Frame        — Basic LSB encode/decode UI
  ├─ Level2Frame        — Password-protected encode/decode UI
  ├─ Level3Frame        — AES-256 encode/decode UI
  ├─ Level4Frame        — Image-in-image encode/decode + analysis UI
  └─ AnalysisFrame      — Standalone image analysis (histograms, bit-planes)

Design: Dark cybersecurity aesthetic — deep navy, cyan accents, monospace labels.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import os
import sys
from PIL import Image as PILImage, ImageTk

# ── Add project root to path ──────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import BasicLSB, PasswordLSB, AESLSBStego, ImageInImage
from utils.analysis import plot_histogram, plot_bit_planes, plot_comparison


# ══════════════════════════════════════════════════════════════
# THEME CONSTANTS
# ══════════════════════════════════════════════════════════════

DARK    = "#0d1117"
DARKER  = "#090d13"
PANEL   = "#161b22"
BORDER  = "#21262d"
CYAN    = "#00d9ff"
CYAN2   = "#00b4cc"
GREEN   = "#3fb950"
YELLOW  = "#d29922"
RED     = "#f85149"
WHITE   = "#e6edf3"
GREY    = "#8b949e"
MONO    = ("Courier New", 10)
MONO_LG = ("Courier New", 12)
SANS    = ("Segoe UI", 10)
SANS_LG = ("Segoe UI", 13, "bold")


# ══════════════════════════════════════════════════════════════
# REUSABLE WIDGET HELPERS
# ══════════════════════════════════════════════════════════════

class ThemedFrame(tk.Frame):
    def __init__(self, master, **kw):
        kw.setdefault('bg', PANEL)
        kw.setdefault('relief', 'flat')
        super().__init__(master, **kw)


class SectionLabel(tk.Label):
    def __init__(self, master, text, **kw):
        kw.update(text=text, bg=PANEL, fg=CYAN,
                  font=("Segoe UI", 11, "bold"), anchor='w')
        super().__init__(master, **kw)


class FieldLabel(tk.Label):
    def __init__(self, master, text, **kw):
        kw.update(text=text, bg=PANEL, fg=GREY,
                  font=MONO, anchor='w')
        super().__init__(master, **kw)


class PathEntry(tk.Frame):
    """Entry + Browse button row for file paths."""
    def __init__(self, master, label: str, mode: str = "open",
                 filetypes=None, **kw):
        super().__init__(master, bg=PANEL)
        self._mode      = mode
        self._filetypes = filetypes or [("PNG Images", "*.png"),
                                         ("BMP Images", "*.bmp"),
                                         ("All files",  "*.*")]
        FieldLabel(self, label).pack(anchor='w')
        row = tk.Frame(self, bg=PANEL)
        row.pack(fill='x')

        self.var = tk.StringVar()
        self._entry = tk.Entry(row, textvariable=self.var,
                               bg=DARKER, fg=WHITE, font=MONO,
                               insertbackground=CYAN,
                               relief='flat', bd=0,
                               highlightthickness=1,
                               highlightbackground=BORDER,
                               highlightcolor=CYAN)
        self._entry.pack(side='left', fill='x', expand=True, ipady=6, padx=(0, 6))

        tk.Button(row, text="Browse", font=("Segoe UI", 9),
                  bg=BORDER, fg=GREY, activebackground=CYAN,
                  activeforeground=DARKER, relief='flat', bd=0,
                  cursor='hand2', padx=10,
                  command=self._browse).pack(side='right')

    def _browse(self):
        if self._mode == "save":
            path = filedialog.asksaveasfilename(
                defaultextension=".png", filetypes=self._filetypes)
        else:
            path = filedialog.askopenfilename(filetypes=self._filetypes)
        if path:
            self.var.set(path)

    @property
    def value(self) -> str:
        return self.var.get().strip()


class CyanButton(tk.Button):
    def __init__(self, master, text, command=None, color=CYAN, **kw):
        kw.update(
            text=text, command=command,
            bg=color, fg=DARKER,
            font=("Segoe UI", 10, "bold"),
            relief='flat', bd=0,
            activebackground=CYAN2,
            activeforeground=DARKER,
            cursor='hand2',
            padx=18, pady=8,
        )
        super().__init__(master, **kw)


class StatusBar(tk.Label):
    def __init__(self, master, **kw):
        kw.update(bg=DARKER, fg=GREY, font=MONO,
                  anchor='w', padx=10, pady=4)
        super().__init__(master, **kw)
        self.set("Ready.", GREY)

    def set(self, msg: str, color=None):
        self.config(text=f"  ●  {msg}", fg=color or GREY)
        self.update_idletasks()


class ImagePreview(tk.Label):
    """Thumbnail image preview widget."""
    def __init__(self, master, size=(220, 160), label="", **kw):
        self._size  = size
        self._label = label
        outer = ThemedFrame(master,
                            highlightthickness=1,
                            highlightbackground=BORDER)
        outer.pack(**kw)
        tk.Label(outer, text=label, bg=PANEL, fg=GREY,
                 font=("Segoe UI", 8)).pack(pady=(4, 0))
        super().__init__(outer, bg=DARKER, width=size[0], height=size[1])
        self.pack(padx=6, pady=(0, 6))
        self._show_placeholder()

    def _show_placeholder(self):
        placeholder = PILImage.new('RGB', self._size, color=(22, 27, 34))
        self._photo = ImageTk.PhotoImage(placeholder)
        self.config(image=self._photo)

    def load(self, path_or_pil):
        try:
            if isinstance(path_or_pil, str):
                img = PILImage.open(path_or_pil)
            else:
                img = path_or_pil
            img.thumbnail(self._size, PILImage.LANCZOS)
            self._photo = ImageTk.PhotoImage(img)
            self.config(image=self._photo)
        except Exception:
            self._show_placeholder()


# ══════════════════════════════════════════════════════════════
# LOG PANEL
# ══════════════════════════════════════════════════════════════

class LogPanel(ThemedFrame):
    """Scrollable monospace log output."""
    def __init__(self, master, height=8, **kw):
        super().__init__(master, **kw)
        lbl = tk.Label(self, text="Log Output", bg=PANEL, fg=GREY,
                       font=("Segoe UI", 9))
        lbl.pack(anchor='w', padx=6, pady=(6, 2))

        self._text = scrolledtext.ScrolledText(
            self, height=height,
            bg=DARKER, fg=GREEN,
            font=("Courier New", 9),
            relief='flat', bd=0,
            state='disabled',
            wrap='word',
            insertbackground=CYAN,
        )
        self._text.pack(fill='both', expand=True, padx=6, pady=(0, 6))
        self._text.tag_config('error',   foreground=RED)
        self._text.tag_config('success', foreground=GREEN)
        self._text.tag_config('info',    foreground=CYAN)
        self._text.tag_config('warn',    foreground=YELLOW)

    def log(self, msg: str, level: str = 'info'):
        self._text.config(state='normal')
        self._text.insert('end', msg + '\n', level)
        self._text.see('end')
        self._text.config(state='disabled')

    def clear(self):
        self._text.config(state='normal')
        self._text.delete('1.0', 'end')
        self._text.config(state='disabled')


# ══════════════════════════════════════════════════════════════
# DASHBOARD
# ══════════════════════════════════════════════════════════════

class DashboardFrame(ThemedFrame):
    def __init__(self, master, nav_callback, **kw):
        super().__init__(master, **kw)
        self._nav = nav_callback
        self._build()

    def _build(self):
        # Header
        hdr = tk.Frame(self, bg=DARKER)
        hdr.pack(fill='x')
        tk.Label(hdr, text="🔐  StegoVault",
                 bg=DARKER, fg=CYAN,
                 font=("Courier New", 28, "bold")).pack(pady=(30, 4))
        tk.Label(hdr, text="Image Steganography Suite  —  Basic → Expert",
                 bg=DARKER, fg=GREY,
                 font=("Segoe UI", 12)).pack(pady=(0, 30))

        # Cards grid
        cards_frame = tk.Frame(self, bg=DARK)
        cards_frame.pack(fill='both', expand=True, padx=40, pady=20)

        cards = [
            ("L1", "Basic LSB",
             "Hide text in any image\nusing Least Significant Bit.\nNo encryption.",
             GREEN, "level1"),
            ("L2", "Password Protected",
             "XOR-encrypt your message.\nSHA-256 password verification.\nWrong password → rejected.",
             YELLOW, "level2"),
            ("L3", "AES-256 Encrypted",
             "Military-grade AES-256-CBC.\nPBKDF2 key derivation.\n200,000 hash iterations.",
             CYAN, "level3"),
            ("L4", "Image in Image",
             "Hide an entire image inside\nanother image. PSNR/MSE\nquality analysis included.",
             RED, "level4"),
            ("📊", "Analysis",
             "Histograms, bit-planes,\ncover vs stego comparison,\ndifference maps.",
             "#a371f7", "analysis"),
        ]

        for i, (badge, title, desc, color, key) in enumerate(cards):
            row, col = divmod(i, 3)
            card = tk.Frame(cards_frame, bg=PANEL,
                            highlightthickness=1,
                            highlightbackground=BORDER,
                            cursor='hand2')
            card.grid(row=row, column=col, padx=12, pady=12, sticky='nsew')
            cards_frame.grid_columnconfigure(col, weight=1)

            tk.Label(card, text=badge, bg=color, fg=DARKER,
                     font=("Courier New", 20, "bold"),
                     width=4, pady=8).pack(fill='x')
            tk.Label(card, text=title, bg=PANEL, fg=WHITE,
                     font=("Segoe UI", 12, "bold"),
                     pady=8).pack()
            tk.Label(card, text=desc, bg=PANEL, fg=GREY,
                     font=("Segoe UI", 9),
                     justify='center', pady=4).pack(padx=10, pady=(0, 10))

            btn_color = color
            tk.Button(card, text="Open →",
                      bg=btn_color, fg=DARKER,
                      font=("Segoe UI", 9, "bold"),
                      relief='flat', bd=0,
                      cursor='hand2', pady=6,
                      command=lambda k=key: self._nav(k)).pack(fill='x',
                                                                padx=10, pady=(0, 12))

        # Footer
        tk.Label(self,
                 text="Tools: Python  OpenCV  NumPy  Cryptography  Pillow  Tkinter  Matplotlib  AES-256  SHA-256",
                 bg=DARK, fg=BORDER,
                 font=("Courier New", 8)).pack(side='bottom', pady=8)


# ══════════════════════════════════════════════════════════════
# LEVEL 1
# ══════════════════════════════════════════════════════════════

class Level1Frame(ThemedFrame):
    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        self._engine = BasicLSB()
        self._build()

    def _build(self):
        SectionLabel(self, "Level 1 — Basic LSB Steganography").pack(
            fill='x', padx=20, pady=(16, 4))
        tk.Label(self,
                 text="Hide text in an image by modifying the Least Significant Bit of each pixel byte.",
                 bg=PANEL, fg=GREY, font=SANS).pack(anchor='w', padx=20, pady=(0, 12))

        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=16, pady=8)

        encode_tab = ThemedFrame(nb)
        decode_tab = ThemedFrame(nb)
        nb.add(encode_tab, text="  Encode  ")
        nb.add(decode_tab, text="  Decode  ")

        self._build_encode(encode_tab)
        self._build_decode(decode_tab)

    def _build_encode(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=0)

        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._enc_cover  = PathEntry(left, "Cover Image (input):")
        self._enc_cover.pack(fill='x', pady=6)
        self._enc_cover.var.trace_add('write',
            lambda *_: self._preview_cover.load(self._enc_cover.value)
            if os.path.isfile(self._enc_cover.value) else None)

        self._enc_output = PathEntry(left, "Output Stego Image (save as .png):",
                                     mode="save")
        self._enc_output.pack(fill='x', pady=6)

        FieldLabel(left, "Secret Message:").pack(anchor='w', pady=(10, 2))
        self._enc_msg = scrolledtext.ScrolledText(
            left, height=5,
            bg=DARKER, fg=WHITE, font=MONO,
            relief='flat', bd=0,
            insertbackground=CYAN,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=CYAN)
        self._enc_msg.pack(fill='x', pady=(0, 10))

        self._enc_log = LogPanel(left, height=5)
        self._enc_log.pack(fill='x')

        CyanButton(left, "🔒  Encode & Save",
                   command=self._do_encode,
                   color=GREEN).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        self._preview_cover = ImagePreview(right, label="Cover Preview")
        self._cap_label = tk.Label(right, text="", bg=PANEL, fg=GREY,
                                   font=("Courier New", 8), justify='left')
        self._cap_label.pack(anchor='w', padx=6)

        self._enc_cover.var.trace_add('write', self._update_capacity)

    def _update_capacity(self, *_):
        path = self._enc_cover.value
        if os.path.isfile(path):
            try:
                cap = self._engine.capacity(path)
                self._cap_label.config(
                    text=f"Size: {cap.width}×{cap.height}  |  "
                         f"Capacity: {cap.max_chars:,} chars")
            except Exception:
                pass

    def _do_encode(self):
        cover  = self._enc_cover.value
        output = self._enc_output.value
        msg    = self._enc_msg.get('1.0', 'end').strip()

        self._enc_log.clear()
        if not cover or not output or not msg:
            self._enc_log.log("⚠  Fill in all fields.", 'warn')
            return

        self._enc_log.log(f"Cover   : {cover}", 'info')
        self._enc_log.log(f"Output  : {output}", 'info')
        self._enc_log.log(f"Message : {len(msg)} characters", 'info')

        def run():
            result = self._engine.encode(cover, output, message=msg)
            if result.success:
                self._enc_log.log(
                    f"✓ {result.message}\n"
                    f"  Bits used: {result.bits_used:,} / {result.bits_available:,}", 'success')
            else:
                self._enc_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()

    def _build_decode(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._dec_stego = PathEntry(left, "Stego Image:")
        self._dec_stego.pack(fill='x', pady=6)
        self._dec_stego.var.trace_add('write',
            lambda *_: self._preview_stego.load(self._dec_stego.value)
            if os.path.isfile(self._dec_stego.value) else None)

        FieldLabel(left, "Extracted Message:").pack(anchor='w', pady=(12, 2))
        self._dec_result = scrolledtext.ScrolledText(
            left, height=6,
            bg=DARKER, fg=GREEN, font=MONO,
            relief='flat', bd=0,
            state='disabled',
            highlightthickness=1,
            highlightbackground=BORDER)
        self._dec_result.pack(fill='x')

        self._dec_log = LogPanel(left, height=4)
        self._dec_log.pack(fill='x', pady=(8, 0))

        CyanButton(left, "🔓  Decode",
                   command=self._do_decode).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        self._preview_stego = ImagePreview(right, label="Stego Preview")

    def _do_decode(self):
        stego = self._dec_stego.value
        self._dec_log.clear()
        if not stego:
            self._dec_log.log("⚠  Select a stego image.", 'warn')
            return

        def run():
            result = self._engine.decode(stego)
            if result.success:
                self._dec_result.config(state='normal')
                self._dec_result.delete('1.0', 'end')
                self._dec_result.insert('end', result.secret)
                self._dec_result.config(state='disabled')
                self._dec_log.log(f"✓ {result.message}  ({len(result.secret)} chars)", 'success')
            else:
                self._dec_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()


# ══════════════════════════════════════════════════════════════
# LEVEL 2
# ══════════════════════════════════════════════════════════════

class Level2Frame(ThemedFrame):
    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        self._engine = PasswordLSB()
        self._build()

    def _build(self):
        SectionLabel(self, "Level 2 — Password Protected Steganography").pack(
            fill='x', padx=20, pady=(16, 4))
        tk.Label(self,
                 text="XOR-encrypt your message and embed it. SHA-256 password hash guards extraction.",
                 bg=PANEL, fg=GREY, font=SANS).pack(anchor='w', padx=20, pady=(0, 12))

        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=16, pady=8)
        enc_tab = ThemedFrame(nb)
        dec_tab = ThemedFrame(nb)
        nb.add(enc_tab, text="  Encode  ")
        nb.add(dec_tab, text="  Decode  ")
        self._build_encode_tab(enc_tab)
        self._build_decode_tab(dec_tab)

    def _build_encode_tab(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._e_cover  = PathEntry(left, "Cover Image:")
        self._e_cover.pack(fill='x', pady=6)

        self._e_output = PathEntry(left, "Output Stego Image:", mode="save")
        self._e_output.pack(fill='x', pady=6)

        FieldLabel(left, "Secret Message:").pack(anchor='w', pady=(8, 2))
        self._e_msg = scrolledtext.ScrolledText(
            left, height=4, bg=DARKER, fg=WHITE, font=MONO,
            relief='flat', bd=0, insertbackground=CYAN,
            highlightthickness=1, highlightbackground=BORDER)
        self._e_msg.pack(fill='x')

        pw_row = tk.Frame(left, bg=PANEL)
        pw_row.pack(fill='x', pady=(10, 0))
        FieldLabel(pw_row, "Password:").pack(side='left')
        self._e_pw = tk.Entry(pw_row, show='•',
                              bg=DARKER, fg=WHITE, font=MONO,
                              relief='flat', bd=0,
                              insertbackground=CYAN,
                              highlightthickness=1,
                              highlightbackground=BORDER)
        self._e_pw.pack(side='left', fill='x', expand=True, ipady=6, padx=(8, 0))

        self._e_log = LogPanel(left, height=5)
        self._e_log.pack(fill='x', pady=(12, 0))

        CyanButton(left, "🔒  Encrypt & Encode",
                   command=self._do_encode, color=YELLOW).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        ImagePreview(right, label="Cover Preview")

    def _do_encode(self):
        cover  = self._e_cover.value
        output = self._e_output.value
        msg    = self._e_msg.get('1.0', 'end').strip()
        pwd    = self._e_pw.get().strip()

        self._e_log.clear()
        if not all([cover, output, msg, pwd]):
            self._e_log.log("⚠  All fields are required.", 'warn')
            return

        def run():
            result = self._engine.encode(cover, output, message=msg, password=pwd)
            if result.success:
                self._e_log.log(f"✓ {result.message}", 'success')
                self._e_log.log(f"  Encrypted bytes: {result.extra.get('encrypted_bytes', '?')}", 'info')
            else:
                self._e_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()

    def _build_decode_tab(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._d_stego = PathEntry(left, "Stego Image:")
        self._d_stego.pack(fill='x', pady=6)

        pw_row = tk.Frame(left, bg=PANEL)
        pw_row.pack(fill='x', pady=6)
        FieldLabel(pw_row, "Password:").pack(side='left')
        self._d_pw = tk.Entry(pw_row, show='•',
                              bg=DARKER, fg=WHITE, font=MONO,
                              relief='flat', bd=0, insertbackground=CYAN,
                              highlightthickness=1, highlightbackground=BORDER)
        self._d_pw.pack(side='left', fill='x', expand=True, ipady=6, padx=(8, 0))

        FieldLabel(left, "Decrypted Message:").pack(anchor='w', pady=(10, 2))
        self._d_result = scrolledtext.ScrolledText(
            left, height=6, bg=DARKER, fg=GREEN, font=MONO,
            relief='flat', bd=0, state='disabled',
            highlightthickness=1, highlightbackground=BORDER)
        self._d_result.pack(fill='x')

        self._d_log = LogPanel(left, height=4)
        self._d_log.pack(fill='x', pady=(8, 0))

        CyanButton(left, "🔓  Verify & Decode",
                   command=self._do_decode, color=YELLOW).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        ImagePreview(right, label="Stego Preview")

    def _do_decode(self):
        stego = self._d_stego.value
        pwd   = self._d_pw.get().strip()
        self._d_log.clear()
        if not stego or not pwd:
            self._d_log.log("⚠  Stego image and password required.", 'warn')
            return

        def run():
            result = self._engine.decode(stego, password=pwd)
            if result.success:
                self._d_result.config(state='normal')
                self._d_result.delete('1.0', 'end')
                self._d_result.insert('end', result.secret)
                self._d_result.config(state='disabled')
                self._d_log.log(f"✓ {result.message}", 'success')
            else:
                self._d_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()


# ══════════════════════════════════════════════════════════════
# LEVEL 3
# ══════════════════════════════════════════════════════════════

class Level3Frame(ThemedFrame):
    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        self._engine = AESLSBStego()
        self._build()

    def _build(self):
        SectionLabel(self, "Level 3 — AES-256 Encrypted Steganography").pack(
            fill='x', padx=20, pady=(16, 4))
        tk.Label(self,
                 text="AES-256-CBC encryption with PBKDF2-HMAC-SHA256 key derivation (200K iterations).",
                 bg=PANEL, fg=GREY, font=SANS).pack(anchor='w', padx=20, pady=(0, 12))

        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=16, pady=8)
        enc_tab = ThemedFrame(nb)
        dec_tab = ThemedFrame(nb)
        nb.add(enc_tab, text="  Encode  ")
        nb.add(dec_tab, text="  Decode  ")
        self._build_enc(enc_tab)
        self._build_dec(dec_tab)

    def _build_enc(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._e_cover  = PathEntry(left, "Cover Image:")
        self._e_cover.pack(fill='x', pady=6)
        self._e_output = PathEntry(left, "Output Stego Image:", mode="save")
        self._e_output.pack(fill='x', pady=6)

        FieldLabel(left, "Secret Message:").pack(anchor='w', pady=(8, 2))
        self._e_msg = scrolledtext.ScrolledText(
            left, height=5, bg=DARKER, fg=WHITE, font=MONO,
            relief='flat', bd=0, insertbackground=CYAN,
            highlightthickness=1, highlightbackground=BORDER)
        self._e_msg.pack(fill='x')

        pw_row = tk.Frame(left, bg=PANEL)
        pw_row.pack(fill='x', pady=(10, 0))
        FieldLabel(pw_row, "Password:").pack(side='left')
        self._e_pw = tk.Entry(pw_row, show='•',
                              bg=DARKER, fg=WHITE, font=MONO,
                              relief='flat', bd=0, insertbackground=CYAN,
                              highlightthickness=1, highlightbackground=BORDER)
        self._e_pw.pack(side='left', fill='x', expand=True, ipady=6, padx=(8, 0))

        # Crypto info panel
        info = ThemedFrame(parent if False else left,
                           bg="#0a1a2a",
                           highlightthickness=1,
                           highlightbackground=CYAN)
        info.pack(fill='x', pady=(12, 0))
        tk.Label(info,
                 text=("🔐  AES-256-CBC  +  PKCS7  +  PBKDF2-HMAC-SHA256\n"
                       "Salt: 16B random/run   IV: 16B random/run   Iter: 200,000"),
                 bg="#0a1a2a", fg=CYAN,
                 font=("Courier New", 8), justify='left').pack(
                     anchor='w', padx=10, pady=6)

        self._e_log = LogPanel(left, height=5)
        self._e_log.pack(fill='x', pady=(10, 0))

        CyanButton(left, "🔒  AES Encrypt & Embed",
                   command=self._do_encode, color=CYAN).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        ImagePreview(right, label="Cover Preview")

    def _do_encode(self):
        cover  = self._e_cover.value
        output = self._e_output.value
        msg    = self._e_msg.get('1.0', 'end').strip()
        pwd    = self._e_pw.get().strip()
        self._e_log.clear()
        if not all([cover, output, msg, pwd]):
            self._e_log.log("⚠  All fields required.", 'warn')
            return
        self._e_log.log("⏳  Deriving AES key (PBKDF2 × 200,000 rounds)…", 'info')

        def run():
            result = self._engine.encode(cover, output, message=msg, password=pwd)
            if result.success:
                ex = result.extra
                self._e_log.log(f"✓ {result.message}", 'success')
                self._e_log.log(
                    f"  Plaintext : {ex.get('plaintext_bytes')} bytes\n"
                    f"  Ciphertext: {ex.get('ciphertext_bytes')} bytes\n"
                    f"  Header    : {ex.get('overhead_bytes')} bytes", 'info')
            else:
                self._e_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()

    def _build_dec(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._d_stego = PathEntry(left, "Stego Image:")
        self._d_stego.pack(fill='x', pady=6)

        pw_row = tk.Frame(left, bg=PANEL)
        pw_row.pack(fill='x', pady=6)
        FieldLabel(pw_row, "Password:").pack(side='left')
        self._d_pw = tk.Entry(pw_row, show='•',
                              bg=DARKER, fg=WHITE, font=MONO,
                              relief='flat', bd=0, insertbackground=CYAN,
                              highlightthickness=1, highlightbackground=BORDER)
        self._d_pw.pack(side='left', fill='x', expand=True, ipady=6, padx=(8, 0))

        FieldLabel(left, "Decrypted Message:").pack(anchor='w', pady=(10, 2))
        self._d_result = scrolledtext.ScrolledText(
            left, height=7, bg=DARKER, fg=GREEN, font=MONO,
            relief='flat', bd=0, state='disabled',
            highlightthickness=1, highlightbackground=BORDER)
        self._d_result.pack(fill='x')

        self._d_log = LogPanel(left, height=4)
        self._d_log.pack(fill='x', pady=(8, 0))

        CyanButton(left, "🔓  Decrypt & Decode",
                   command=self._do_decode, color=CYAN).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        ImagePreview(right, label="Stego Preview")

    def _do_decode(self):
        stego = self._d_stego.value
        pwd   = self._d_pw.get().strip()
        self._d_log.clear()
        if not stego or not pwd:
            self._d_log.log("⚠  Stego image and password required.", 'warn')
            return
        self._d_log.log("⏳  Deriving AES key…", 'info')

        def run():
            result = self._engine.decode(stego, password=pwd)
            if result.success:
                self._d_result.config(state='normal')
                self._d_result.delete('1.0', 'end')
                self._d_result.insert('end', result.secret)
                self._d_result.config(state='disabled')
                self._d_log.log(f"✓ {result.message}  ({len(result.secret)} chars)", 'success')
            else:
                self._d_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()


# ══════════════════════════════════════════════════════════════
# LEVEL 4
# ══════════════════════════════════════════════════════════════

class Level4Frame(ThemedFrame):
    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        self._engine         = ImageInImage()
        self._last_cover     = None
        self._last_stego     = None
        self._last_secret    = None
        self._last_recovered = None
        self._build()

    def _build(self):
        SectionLabel(self, "Level 4 — Image in Image Steganography (Expert)").pack(
            fill='x', padx=20, pady=(16, 4))
        tk.Label(self,
                 text="Hide a complete image inside another image using 4-bit nibble embedding with PSNR/MSE analysis.",
                 bg=PANEL, fg=GREY, font=SANS).pack(anchor='w', padx=20, pady=(0, 12))

        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=16, pady=8)
        enc_tab  = ThemedFrame(nb)
        dec_tab  = ThemedFrame(nb)
        qual_tab = ThemedFrame(nb)
        nb.add(enc_tab,  text="  Encode  ")
        nb.add(dec_tab,  text="  Decode  ")
        nb.add(qual_tab, text="  Quality Analysis  ")
        self._build_enc(enc_tab)
        self._build_dec(dec_tab)
        self._build_quality(qual_tab)

    def _build_enc(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._e_cover  = PathEntry(left, "Cover Image (carrier):")
        self._e_cover.pack(fill='x', pady=6)
        self._e_cover.var.trace_add('write', lambda *_: self._prev_cover.load(
            self._e_cover.value) if os.path.isfile(self._e_cover.value) else None)

        self._e_secret = PathEntry(left, "Secret Image (to hide):")
        self._e_secret.pack(fill='x', pady=6)
        self._e_secret.var.trace_add('write', lambda *_: self._prev_secret.load(
            self._e_secret.value) if os.path.isfile(self._e_secret.value) else None)

        self._e_output = PathEntry(left, "Output Stego Image:", mode="save")
        self._e_output.pack(fill='x', pady=6)

        # Technique info
        info = tk.Frame(left, bg="#1a0d2e",
                        highlightthickness=1, highlightbackground="#a371f7")
        info.pack(fill='x', pady=(8, 0))
        tk.Label(info,
                 text=("Encoding:  stego = (cover & 0xF0) | (secret >> 4)\n"
                       "4 bits of secret stored per pixel byte  —  cover changes ≤ 15/255"),
                 bg="#1a0d2e", fg="#a371f7",
                 font=("Courier New", 8), justify='left').pack(anchor='w', padx=10, pady=6)

        self._e_log = LogPanel(left, height=5)
        self._e_log.pack(fill='x', pady=(10, 0))
        CyanButton(left, "🖼  Embed Image",
                   command=self._do_encode, color="#a371f7").pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        self._prev_cover  = ImagePreview(right, label="Cover Image")
        self._prev_secret = ImagePreview(right, label="Secret Image")

    def _do_encode(self):
        cover  = self._e_cover.value
        secret = self._e_secret.value
        output = self._e_output.value
        self._e_log.clear()
        if not all([cover, secret, output]):
            self._e_log.log("⚠  All paths required.", 'warn')
            return

        self._last_cover  = cover
        self._last_secret = secret
        self._last_stego  = output

        def run():
            result = self._engine.encode(cover, output, secret_path=secret)
            if result.success:
                ex = result.extra
                self._e_log.log(f"✓ {result.message}", 'success')
                self._e_log.log(
                    f"  PSNR (cover↔stego): {ex.get('psnr')} dB\n"
                    f"  MSE  (cover↔stego): {ex.get('mse')}\n"
                    f"  Dimensions        : {ex.get('dimensions')}", 'info')
            else:
                self._e_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()

    def _build_dec(self, parent):
        left = ThemedFrame(parent)
        left.pack(side='left', fill='both', expand=True, padx=(16, 8), pady=16)

        self._d_stego  = PathEntry(left, "Stego Image:")
        self._d_stego.pack(fill='x', pady=6)

        self._d_output = PathEntry(left, "Save Recovered Image as:", mode="save")
        self._d_output.pack(fill='x', pady=6)

        self._d_log = LogPanel(left, height=5)
        self._d_log.pack(fill='x', pady=(10, 0))
        CyanButton(left, "🔍  Extract Hidden Image",
                   command=self._do_decode, color=RED).pack(pady=12, anchor='e')

        right = ThemedFrame(parent)
        right.pack(side='right', fill='y', padx=(0, 16), pady=16)
        self._prev_stego     = ImagePreview(right, label="Stego Image")
        self._prev_recovered = ImagePreview(right, label="Recovered Image")

        self._d_stego.var.trace_add('write', lambda *_: self._prev_stego.load(
            self._d_stego.value) if os.path.isfile(self._d_stego.value) else None)

    def _do_decode(self):
        stego  = self._d_stego.value
        output = self._d_output.value
        self._d_log.clear()
        if not stego:
            self._d_log.log("⚠  Select stego image.", 'warn')
            return

        self._last_stego     = stego
        self._last_recovered = output

        def run():
            result = self._engine.decode(stego, output_path=output)
            if result.success:
                self._d_log.log(f"✓ {result.message}", 'success')
                if output and os.path.isfile(output):
                    self._prev_recovered.load(output)
            else:
                self._d_log.log(f"✗ {result.message}", 'error')

        threading.Thread(target=run, daemon=True).start()

    def _build_quality(self, parent):
        ctrl = ThemedFrame(parent)
        ctrl.pack(fill='x', padx=16, pady=12)

        self._q_cover     = PathEntry(ctrl, "Cover Image:")
        self._q_cover.pack(fill='x', pady=4)
        self._q_stego     = PathEntry(ctrl, "Stego Image:")
        self._q_stego.pack(fill='x', pady=4)
        self._q_secret    = PathEntry(ctrl, "Original Secret Image (optional):")
        self._q_secret.pack(fill='x', pady=4)
        self._q_recovered = PathEntry(ctrl, "Recovered Image (optional):")
        self._q_recovered.pack(fill='x', pady=4)

        self._q_metrics = tk.Label(parent,
                                   text="Run analysis to see metrics",
                                   bg=PANEL, fg=GREY,
                                   font=("Courier New", 9), justify='left')
        self._q_metrics.pack(anchor='w', padx=16)

        self._q_canvas = tk.Label(parent, bg=DARKER)
        self._q_canvas.pack(fill='both', expand=True, padx=16, pady=8)

        CyanButton(ctrl, "📊  Run Analysis",
                   command=self._do_analysis, color=CYAN).pack(pady=8, anchor='e')

    def _do_analysis(self):
        cover     = self._q_cover.value
        stego     = self._q_stego.value
        secret    = self._q_secret.value    or None
        recovered = self._q_recovered.value or None

        if not cover or not stego:
            messagebox.showwarning("Missing paths", "Cover and stego images required.")
            return

        def run():
            try:
                report = self._engine.get_quality_report(
                    cover, stego, secret or "", recovered or "")
                cs = report['cover_vs_stego']
                txt = (f"Cover ↔ Stego     MSE={cs['mse']:.4f}   PSNR={cs['psnr']:.2f} dB")
                if 'secret_vs_recovered' in report:
                    sr  = report['secret_vs_recovered']
                    txt += (f"\nSecret ↔ Recovered  MSE={sr['mse']:.4f}   PSNR={sr['psnr']:.2f} dB")
                self._q_metrics.config(text=txt, fg=CYAN)

                pil_fig = plot_comparison(
                    cover, stego,
                    recovered_path=recovered,
                    secret_path=secret)
                max_w, max_h = 900, 480
                pil_fig.thumbnail((max_w, max_h), PILImage.LANCZOS)
                photo = ImageTk.PhotoImage(pil_fig)
                self._q_canvas.config(image=photo)
                self._q_canvas._photo = photo    # keep reference
            except Exception as e:
                messagebox.showerror("Analysis Error", str(e))

        threading.Thread(target=run, daemon=True).start()


# ══════════════════════════════════════════════════════════════
# ANALYSIS FRAME
# ══════════════════════════════════════════════════════════════

class AnalysisFrame(ThemedFrame):
    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        self._build()

    def _build(self):
        SectionLabel(self, "Image Analysis Tools").pack(
            fill='x', padx=20, pady=(16, 4))
        tk.Label(self,
                 text="Inspect colour histograms and bit-plane structures of any image.",
                 bg=PANEL, fg=GREY, font=SANS).pack(anchor='w', padx=20, pady=(0, 10))

        ctrl = ThemedFrame(self)
        ctrl.pack(fill='x', padx=16, pady=8)
        self._path = PathEntry(ctrl, "Image to analyse:")
        self._path.pack(fill='x', pady=4)

        btn_row = tk.Frame(ctrl, bg=PANEL)
        btn_row.pack(fill='x', pady=6)
        CyanButton(btn_row, "📈  Histogram", command=self._show_hist).pack(side='left', padx=(0,8))
        CyanButton(btn_row, "🔲  Bit Planes", command=self._show_bits,
                   color=YELLOW).pack(side='left')

        self._canvas = tk.Label(self, bg=DARKER)
        self._canvas.pack(fill='both', expand=True, padx=16, pady=8)

    def _show_hist(self):
        p = self._path.value
        if not p or not os.path.isfile(p):
            messagebox.showwarning("No image", "Select an image first.")
            return
        def run():
            img = plot_histogram(p, title=f"Histogram — {os.path.basename(p)}")
            self._display(img)
        threading.Thread(target=run, daemon=True).start()

    def _show_bits(self):
        p = self._path.value
        if not p or not os.path.isfile(p):
            messagebox.showwarning("No image", "Select an image first.")
            return
        def run():
            img = plot_bit_planes(p)
            self._display(img)
        threading.Thread(target=run, daemon=True).start()

    def _display(self, pil_img: PILImage.Image):
        pil_img.thumbnail((960, 500), PILImage.LANCZOS)
        photo = ImageTk.PhotoImage(pil_img)
        self._canvas.config(image=photo)
        self._canvas._photo = photo


# ══════════════════════════════════════════════════════════════
# MAIN APPLICATION
# ══════════════════════════════════════════════════════════════

class StegoVaultApp(tk.Tk):
    """Root application window with side navigation."""

    def __init__(self):
        super().__init__()
        self.title("StegoVault — Image Steganography Suite")
        self.geometry("1100x760")
        self.minsize(900, 620)
        self.configure(bg=DARKER)
        self._active_btn = None
        self._pages      = {}
        self._setup_ttk_style()
        self._build_layout()
        self._show_page("dashboard")

    def _setup_ttk_style(self):
        style = ttk.Style(self)
        style.theme_use('clam')
        style.configure('TNotebook',
                         background=PANEL, borderwidth=0, tabmargins=0)
        style.configure('TNotebook.Tab',
                         background=BORDER, foreground=GREY,
                         padding=[14, 6], font=("Segoe UI", 9),
                         borderwidth=0)
        style.map('TNotebook.Tab',
                  background=[('selected', DARK)],
                  foreground=[('selected', CYAN)],
                  expand=[('selected', [0, 0, 0, 2])])

    def _build_layout(self):
        # ── Sidebar ───────────────────────────────────────────
        sidebar = tk.Frame(self, bg=DARKER, width=190)
        sidebar.pack(side='left', fill='y')
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="StegoVault",
                 bg=DARKER, fg=CYAN,
                 font=("Courier New", 14, "bold")).pack(pady=(20, 4))
        tk.Label(sidebar, text="v1.0",
                 bg=DARKER, fg=BORDER,
                 font=("Courier New", 8)).pack(pady=(0, 16))

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill='x', padx=16, pady=4)

        nav_items = [
            ("⌂  Dashboard",        "dashboard"),
            ("L1  Basic LSB",       "level1"),
            ("L2  Password",        "level2"),
            ("L3  AES-256",         "level3"),
            ("L4  Image in Image",  "level4"),
            ("📊  Analysis",         "analysis"),
        ]

        self._nav_buttons = {}
        for label, key in nav_items:
            btn = tk.Button(sidebar, text=label,
                            bg=DARKER, fg=GREY,
                            font=("Segoe UI", 10),
                            relief='flat', bd=0,
                            anchor='w', padx=20, pady=9,
                            cursor='hand2',
                            activebackground=PANEL,
                            activeforeground=WHITE,
                            command=lambda k=key: self._show_page(k))
            btn.pack(fill='x')
            self._nav_buttons[key] = btn

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill='x', padx=16, pady=12)

        # Tech stack labels
        for tech in ["OpenCV", "NumPy", "Cryptography",
                     "Pillow", "Matplotlib", "Tkinter"]:
            tk.Label(sidebar, text=f"  ▸ {tech}",
                     bg=DARKER, fg=BORDER,
                     font=("Courier New", 8),
                     anchor='w').pack(fill='x', padx=16)

        # ── Main content area ─────────────────────────────────
        content_wrapper = tk.Frame(self, bg=DARK)
        content_wrapper.pack(side='left', fill='both', expand=True)

        self._content = tk.Frame(content_wrapper, bg=PANEL)
        self._content.pack(fill='both', expand=True, padx=0, pady=0)

        # Status bar
        self._status = StatusBar(content_wrapper)
        self._status.pack(fill='x', side='bottom')

        # ── Build all pages ───────────────────────────────────
        self._pages = {
            "dashboard": DashboardFrame(self._content, nav_callback=self._show_page),
            "level1":    Level1Frame(self._content),
            "level2":    Level2Frame(self._content),
            "level3":    Level3Frame(self._content),
            "level4":    Level4Frame(self._content),
            "analysis":  AnalysisFrame(self._content),
        }
        for page in self._pages.values():
            page.place(relx=0, rely=0, relwidth=1, relheight=1)

    def _show_page(self, key: str):
        page = self._pages.get(key)
        if page:
            page.lift()
        # Highlight active nav button
        labels = {
            "dashboard": "Dashboard",
            "level1":    "Level 1 — Basic LSB",
            "level2":    "Level 2 — Password",
            "level3":    "Level 3 — AES-256",
            "level4":    "Level 4 — Image in Image",
            "analysis":  "Analysis Tools",
        }
        for k, btn in self._nav_buttons.items():
            if k == key:
                btn.config(bg=PANEL, fg=CYAN)
            else:
                btn.config(bg=DARKER, fg=GREY)
        self._status.set(f"Active: {labels.get(key, key)}", CYAN)


# ══════════════════════════════════════════════════════════════
# ENTRY POINT
# ══════════════════════════════════════════════════════════════

def main():
    app = StegoVaultApp()
    app.mainloop()


if __name__ == "__main__":
    main()