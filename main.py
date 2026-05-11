"""
RSA-OAEP-256 Encryption/Decryption Tool — GUI
==============================================
Modern dark-themed Tkinter GUI for encrypting and decrypting files
using the from-scratch RSA-OAEP-256 implementation.

Usage:
    python main.py
"""

import os
import sys
import time
import threading
import hashlib
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# Ensure the crypto module is importable from the same directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rsa_oaep_crypto as crypto


# ---------------------------------------------------------------------------
# Color palette & styling constants
# ---------------------------------------------------------------------------

BG_DARK       = "#0f1117"
BG_CARD       = "#181b24"
BG_INPUT      = "#23273a"
FG_PRIMARY    = "#e8eaf0"
FG_SECONDARY  = "#8b92a8"
FG_MUTED      = "#555c72"
ACCENT_BLUE   = "#4f8cff"
ACCENT_GREEN  = "#3cdd8c"
ACCENT_RED    = "#ff5c5c"
ACCENT_PURPLE = "#a78bfa"
ACCENT_ORANGE = "#ff9f43"
BORDER_COLOR  = "#2a2e3f"
BUTTON_HOVER  = "#3a6fd8"

FONT_FAMILY   = "Segoe UI"
FONT_TITLE    = (FONT_FAMILY, 22, "bold")
FONT_HEADING  = (FONT_FAMILY, 13, "bold")
FONT_BODY     = (FONT_FAMILY, 10)
FONT_SMALL    = (FONT_FAMILY, 9)
FONT_MONO     = ("Consolas", 9)
FONT_LOG      = ("Consolas", 9)


# ---------------------------------------------------------------------------
# Helper: rounded-corner styled Frame (emulated via border tricks)
# ---------------------------------------------------------------------------

class CardFrame(tk.Frame):
    """A styled card-like frame with padding and border."""

    def __init__(self, parent, **kwargs):
        super().__init__(
            parent,
            bg=BG_CARD,
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
            bd=0,
            **kwargs,
        )


# ---------------------------------------------------------------------------
# Main Application
# ---------------------------------------------------------------------------

class RSAOAEPApp:
    """Main application class."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("RSA-OAEP-256  ·  Encryption & Decryption Tool")
        self.root.configure(bg=BG_DARK)
        self.root.minsize(900, 720)

        # Center window on screen
        w, h = 960, 780
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = (sw - w) // 2
        y = (sh - h) // 2
        self.root.geometry(f"{w}x{h}+{x}+{y}")

        # Configure ttk styles
        self._configure_styles()

        # Build UI
        self._build_ui()

    # -----------------------------------------------------------------------
    # Styling
    # -----------------------------------------------------------------------

    def _configure_styles(self):
        style = ttk.Style()
        style.theme_use("clam")

        # General TFrame
        style.configure("Card.TFrame", background=BG_CARD)

        # Buttons
        style.configure(
            "Accent.TButton",
            background=ACCENT_BLUE,
            foreground="white",
            font=FONT_BODY,
            padding=(14, 7),
            borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[("active", BUTTON_HOVER)],
        )

        style.configure(
            "Green.TButton",
            background=ACCENT_GREEN,
            foreground=BG_DARK,
            font=FONT_BODY,
            padding=(14, 7),
            borderwidth=0,
        )
        style.map(
            "Green.TButton",
            background=[("active", "#2fb877")],
        )

        style.configure(
            "Orange.TButton",
            background=ACCENT_ORANGE,
            foreground=BG_DARK,
            font=FONT_BODY,
            padding=(14, 7),
            borderwidth=0,
        )
        style.map(
            "Orange.TButton",
            background=[("active", "#e68a2e")],
        )

        style.configure(
            "Browse.TButton",
            background=BG_INPUT,
            foreground=FG_PRIMARY,
            font=FONT_SMALL,
            padding=(8, 4),
            borderwidth=0,
        )
        style.map(
            "Browse.TButton",
            background=[("active", BORDER_COLOR)],
        )

        # Progress bar
        style.configure(
            "Custom.Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=ACCENT_BLUE,
            thickness=6,
            borderwidth=0,
        )

    # -----------------------------------------------------------------------
    # UI Construction
    # -----------------------------------------------------------------------

    def _build_ui(self):
        # Main container with scrollable feel
        container = tk.Frame(self.root, bg=BG_DARK)
        container.pack(fill="both", expand=True, padx=20, pady=12)

        # Title bar
        title_frame = tk.Frame(container, bg=BG_DARK)
        title_frame.pack(fill="x", pady=(0, 8))

        # Icon + title
        icon_lbl = tk.Label(
            title_frame, text="🔐", font=(FONT_FAMILY, 26), bg=BG_DARK,
            fg=ACCENT_BLUE,
        )
        icon_lbl.pack(side="left", padx=(0, 8))

        title_lbl = tk.Label(
            title_frame, text="RSA-OAEP-256",
            font=FONT_TITLE, bg=BG_DARK, fg=FG_PRIMARY,
        )
        title_lbl.pack(side="left")

        sub_lbl = tk.Label(
            title_frame,
            text="2048-bit  ·  From-Scratch Implementation",
            font=(FONT_FAMILY, 10), bg=BG_DARK, fg=FG_SECONDARY,
        )
        sub_lbl.pack(side="left", padx=(12, 0), pady=(8, 0))

        # Separator
        sep = tk.Frame(container, bg=BORDER_COLOR, height=1)
        sep.pack(fill="x", pady=(0, 12))

        # Content area — three cards side by side (responsive)
        cards_frame = tk.Frame(container, bg=BG_DARK)
        cards_frame.pack(fill="both", expand=True)
        cards_frame.columnconfigure(0, weight=1)
        cards_frame.columnconfigure(1, weight=1)
        cards_frame.columnconfigure(2, weight=1)

        # Card 1: Key Generation
        self._build_keygen_card(cards_frame, 0)

        # Card 2: Encryption
        self._build_encrypt_card(cards_frame, 1)

        # Card 3: Decryption
        self._build_decrypt_card(cards_frame, 2)

        # Progress bar
        prog_frame = tk.Frame(container, bg=BG_DARK)
        prog_frame.pack(fill="x", pady=(10, 4))

        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(
            prog_frame,
            variable=self.progress_var,
            maximum=100,
            style="Custom.Horizontal.TProgressbar",
        )
        self.progress_bar.pack(fill="x")

        # Log area
        log_frame = CardFrame(container)
        log_frame.pack(fill="both", expand=True, pady=(6, 0))

        log_header = tk.Label(
            log_frame, text="📋  Log Output",
            font=FONT_HEADING, bg=BG_CARD, fg=FG_SECONDARY,
            anchor="w",
        )
        log_header.pack(fill="x", padx=12, pady=(8, 2))

        self.log_text = tk.Text(
            log_frame, height=8, bg=BG_INPUT, fg=FG_PRIMARY,
            font=FONT_LOG, insertbackground=ACCENT_BLUE,
            borderwidth=0, wrap="word",
            selectbackground=ACCENT_BLUE,
            selectforeground="white",
        )
        self.log_text.pack(fill="both", expand=True, padx=12, pady=(0, 10))
        self.log_text.configure(state="disabled")

    # -----------------------------------------------------------------------
    # Card: Key Generation
    # -----------------------------------------------------------------------

    def _build_keygen_card(self, parent, col):
        card = CardFrame(parent)
        card.grid(row=0, column=col, sticky="nsew", padx=5, pady=0)

        # Header
        hdr = tk.Label(
            card, text="🔑  Key Generation",
            font=FONT_HEADING, bg=BG_CARD, fg=ACCENT_PURPLE,
            anchor="w",
        )
        hdr.pack(fill="x", padx=14, pady=(14, 2))

        desc = tk.Label(
            card,
            text="Generate a fresh RSA-2048 key pair\nand save to files.",
            font=FONT_SMALL, bg=BG_CARD, fg=FG_SECONDARY,
            anchor="w", justify="left",
        )
        desc.pack(fill="x", padx=14, pady=(0, 10))

        # Public key output
        self._file_row(card, "Public Key File:", "pub_key_path",
                        save=True, ext=[("Key file", "*.pub"),
                                        ("All files", "*.*")])

        # Private key output
        self._file_row(card, "Private Key File:", "priv_key_path",
                        save=True, ext=[("Key file", "*.key"),
                                        ("All files", "*.*")])

        # Generate button
        btn = ttk.Button(
            card, text="⚡  Generate Key Pair",
            style="Orange.TButton",
            command=self._on_generate_keys,
        )
        btn.pack(padx=14, pady=(8, 14), fill="x")

    # -----------------------------------------------------------------------
    # Card: Encryption
    # -----------------------------------------------------------------------

    def _build_encrypt_card(self, parent, col):
        card = CardFrame(parent)
        card.grid(row=0, column=col, sticky="nsew", padx=5, pady=0)

        hdr = tk.Label(
            card, text="🔒  Encrypt",
            font=FONT_HEADING, bg=BG_CARD, fg=ACCENT_BLUE,
            anchor="w",
        )
        hdr.pack(fill="x", padx=14, pady=(14, 2))

        desc = tk.Label(
            card,
            text="Encrypt a file using RSA-OAEP-256\nwith a public key.",
            font=FONT_SMALL, bg=BG_CARD, fg=FG_SECONDARY,
            anchor="w", justify="left",
        )
        desc.pack(fill="x", padx=14, pady=(0, 10))

        # Plaintext input
        self._file_row(card, "Plaintext File:", "enc_input_path",
                        ext=[("All files", "*.*")])

        # Key file
        self._file_row(card, "Public Key File:", "enc_key_path",
                        ext=[("Key file", "*.pub"), ("All files", "*.*")])

        # Output
        self._file_row(card, "Output (Ciphertext):", "enc_output_path",
                        save=True,
                        ext=[("Encrypted file", "*.enc"),
                             ("All files", "*.*")])

        btn = ttk.Button(
            card, text="🔒  Encrypt File",
            style="Accent.TButton",
            command=self._on_encrypt,
        )
        btn.pack(padx=14, pady=(8, 14), fill="x")

    # -----------------------------------------------------------------------
    # Card: Decryption
    # -----------------------------------------------------------------------

    def _build_decrypt_card(self, parent, col):
        card = CardFrame(parent)
        card.grid(row=0, column=col, sticky="nsew", padx=5, pady=0)

        hdr = tk.Label(
            card, text="🔓  Decrypt",
            font=FONT_HEADING, bg=BG_CARD, fg=ACCENT_GREEN,
            anchor="w",
        )
        hdr.pack(fill="x", padx=14, pady=(14, 2))

        desc = tk.Label(
            card,
            text="Decrypt a file using RSA-OAEP-256\nwith a private key.",
            font=FONT_SMALL, bg=BG_CARD, fg=FG_SECONDARY,
            anchor="w", justify="left",
        )
        desc.pack(fill="x", padx=14, pady=(0, 10))

        # Ciphertext input
        self._file_row(card, "Ciphertext File:", "dec_input_path",
                        ext=[("Encrypted file", "*.enc"),
                             ("All files", "*.*")])

        # Key file
        self._file_row(card, "Private Key File:", "dec_key_path",
                        ext=[("Key file", "*.key"), ("All files", "*.*")])

        # Output
        self._file_row(card, "Output (Plaintext):", "dec_output_path",
                        save=True, ext=[("All files", "*.*")])

        btn = ttk.Button(
            card, text="🔓  Decrypt File",
            style="Green.TButton",
            command=self._on_decrypt,
        )
        btn.pack(padx=14, pady=(8, 14), fill="x")

    # -----------------------------------------------------------------------
    # Reusable: file selector row
    # -----------------------------------------------------------------------

    def _file_row(self, parent, label_text: str, attr_name: str,
                  save: bool = False, ext=None):
        """Create a labelled file-path entry with browse button."""
        lbl = tk.Label(
            parent, text=label_text,
            font=FONT_SMALL, bg=BG_CARD, fg=FG_SECONDARY, anchor="w",
        )
        lbl.pack(fill="x", padx=14, pady=(4, 1))

        row = tk.Frame(parent, bg=BG_CARD)
        row.pack(fill="x", padx=14, pady=(0, 4))

        var = tk.StringVar()
        setattr(self, attr_name, var)

        entry = tk.Entry(
            row, textvariable=var,
            font=FONT_SMALL, bg=BG_INPUT, fg=FG_PRIMARY,
            insertbackground=ACCENT_BLUE,
            relief="flat", bd=4,
        )
        entry.pack(side="left", fill="x", expand=True)

        def browse():
            if save:
                path = filedialog.asksaveasfilename(filetypes=ext or [])
            else:
                path = filedialog.askopenfilename(filetypes=ext or [])
            if path:
                var.set(path)

        btn = ttk.Button(row, text="…", style="Browse.TButton",
                         command=browse, width=3)
        btn.pack(side="right", padx=(4, 0))

    # -----------------------------------------------------------------------
    # Logging
    # -----------------------------------------------------------------------

    def _log(self, message: str, tag: str = ""):
        """Append a message to the log area."""
        ts = time.strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{ts}] {message}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _set_progress(self, current: int, total: int):
        """Update progress bar from worker thread."""
        pct = (current / total) * 100 if total else 0
        self.root.after(0, lambda: self.progress_var.set(pct))

    # -----------------------------------------------------------------------
    # Actions
    # -----------------------------------------------------------------------

    def _on_generate_keys(self):
        pub_path = self.pub_key_path.get().strip()
        priv_path = self.priv_key_path.get().strip()

        if not pub_path or not priv_path:
            messagebox.showwarning(
                "Missing Paths",
                "Please specify both public and private key file paths.")
            return

        self._log("Generating 2048-bit RSA key pair — this may take a few seconds…")
        self.progress_var.set(0)

        def worker():
            try:
                t0 = time.time()
                n, e, d = crypto.generate_keypair()
                elapsed = time.time() - t0

                crypto.save_public_key(pub_path, n, e)
                crypto.save_private_key(priv_path, n, d)

                self.root.after(0, lambda: self.progress_var.set(100))
                self.root.after(0, lambda: self._log(
                    f"✅ Key pair generated in {elapsed:.2f}s"))
                self.root.after(0, lambda: self._log(
                    f"   Public key  → {pub_path}"))
                self.root.after(0, lambda: self._log(
                    f"   Private key → {priv_path}"))
                self.root.after(0, lambda: self._log(
                    f"   n bit-length: {n.bit_length()}, e: {e}"))
            except Exception as ex:
                self.root.after(0, lambda: self._log(f"❌ Error: {ex}"))
                self.root.after(0, lambda: messagebox.showerror(
                    "Key Generation Error", str(ex)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_encrypt(self):
        input_path = self.enc_input_path.get().strip()
        key_path = self.enc_key_path.get().strip()
        output_path = self.enc_output_path.get().strip()

        if not input_path or not key_path or not output_path:
            messagebox.showwarning(
                "Missing Paths",
                "Please specify the plaintext file, public key file, "
                "and output file path.")
            return

        if not os.path.isfile(input_path):
            messagebox.showerror("File Not Found", f"Plaintext file not found:\n{input_path}")
            return
        if not os.path.isfile(key_path):
            messagebox.showerror("File Not Found", f"Key file not found:\n{key_path}")
            return

        file_size = os.path.getsize(input_path)
        self._log(f"Encrypting: {os.path.basename(input_path)} "
                  f"({file_size:,} bytes)")
        self.progress_var.set(0)

        def worker():
            try:
                t0 = time.time()

                # Compute original SHA-256 for verification
                with open(input_path, "rb") as f:
                    original_data = f.read()
                original_hash = hashlib.sha256(original_data).hexdigest()

                crypto.encrypt_file(
                    input_path, key_path, output_path,
                    progress_callback=self._set_progress)

                elapsed = time.time() - t0
                ct_size = os.path.getsize(output_path)

                self.root.after(0, lambda: self.progress_var.set(100))
                self.root.after(0, lambda: self._log(
                    f"✅ Encryption complete in {elapsed:.2f}s"))
                self.root.after(0, lambda: self._log(
                    f"   Input:  {file_size:,} bytes"))
                self.root.after(0, lambda: self._log(
                    f"   Output: {ct_size:,} bytes → {output_path}"))
                self.root.after(0, lambda: self._log(
                    f"   SHA-256 (original): {original_hash[:16]}…"))
            except Exception as ex:
                self.root.after(0, lambda: self._log(f"❌ Error: {ex}"))
                self.root.after(0, lambda: messagebox.showerror(
                    "Encryption Error", str(ex)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_decrypt(self):
        input_path = self.dec_input_path.get().strip()
        key_path = self.dec_key_path.get().strip()
        output_path = self.dec_output_path.get().strip()

        if not input_path or not key_path or not output_path:
            messagebox.showwarning(
                "Missing Paths",
                "Please specify the ciphertext file, private key file, "
                "and output file path.")
            return

        if not os.path.isfile(input_path):
            messagebox.showerror("File Not Found", f"Ciphertext file not found:\n{input_path}")
            return
        if not os.path.isfile(key_path):
            messagebox.showerror("File Not Found", f"Key file not found:\n{key_path}")
            return

        ct_size = os.path.getsize(input_path)
        self._log(f"Decrypting: {os.path.basename(input_path)} "
                  f"({ct_size:,} bytes)")
        self.progress_var.set(0)

        def worker():
            try:
                t0 = time.time()

                crypto.decrypt_file(
                    input_path, key_path, output_path,
                    progress_callback=self._set_progress)

                elapsed = time.time() - t0
                pt_size = os.path.getsize(output_path)

                # Compute SHA-256 of decrypted output
                with open(output_path, "rb") as f:
                    dec_hash = hashlib.sha256(f.read()).hexdigest()

                self.root.after(0, lambda: self.progress_var.set(100))
                self.root.after(0, lambda: self._log(
                    f"✅ Decryption complete in {elapsed:.2f}s"))
                self.root.after(0, lambda: self._log(
                    f"   Input:  {ct_size:,} bytes"))
                self.root.after(0, lambda: self._log(
                    f"   Output: {pt_size:,} bytes → {output_path}"))
                self.root.after(0, lambda: self._log(
                    f"   SHA-256 (decrypted): {dec_hash[:16]}…"))
            except Exception as ex:
                self.root.after(0, lambda: self._log(f"❌ Error: {ex}"))
                self.root.after(0, lambda: messagebox.showerror(
                    "Decryption Error", str(ex)))

        threading.Thread(target=worker, daemon=True).start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    root = tk.Tk()
    app = RSAOAEPApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
