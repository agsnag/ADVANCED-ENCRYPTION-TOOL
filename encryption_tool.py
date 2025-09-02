"""
encryption_tool.py
Simple AES-256-GCM file encrypt/decrypt with password-derived key.
Usage (CLI):
  python encryption_tool.py encrypt infile outfile
  python encryption_tool.py decrypt infile outfile

It also offers a minimal Tkinter GUI if you run without args:
  python encryption_tool.py
"""

import os
import sys
import struct
from getpass import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

# Constants
MAGIC = b"ENCRv1"           # file magic to identify our format
SALT_SIZE = 16              # bytes
NONCE_SIZE = 12             # AESGCM recommended nonce size
KDF_ITERS = 200_000        # PBKDF2 iterations (reasonable default)

def derive_key(password: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte (256-bit) key from password+salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERS,
        backend=default_backend()
    )
    return kdf.derive(password)

def encrypt_file(in_path: str, out_path: str, password: str):
    """Encrypt file: output format = MAGIC | salt | nonce | ciphertext"""
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password.encode(), salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)

    # read plaintext
    with open(in_path, "rb") as f:
        plaintext = f.read()

    # encrypt (AESGCM returns ciphertext||tag)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    # write structured file
    with open(out_path, "wb") as f:
        f.write(MAGIC)
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)
    print(f"[+] Encrypted {in_path} -> {out_path}")

def decrypt_file(in_path: str, out_path: str, password: str):
    """Decrypt file written by encrypt_file."""
    with open(in_path, "rb") as f:
        content = f.read()

    # basic validation
    if not content.startswith(MAGIC):
        raise ValueError("File format not recognized (bad magic).")

    offset = len(MAGIC)
    salt = content[offset:offset+SALT_SIZE]; offset += SALT_SIZE
    nonce = content[offset:offset+NONCE_SIZE]; offset += NONCE_SIZE
    ciphertext = content[offset:]

    key = derive_key(password.encode(), salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except Exception as e:
        raise ValueError("Decryption failed (wrong password or corrupted file).") from e

    with open(out_path, "wb") as f:
        f.write(plaintext)
    print(f"[+] Decrypted {in_path} -> {out_path}")

# ---------- Minimal CLI ----------
def cli_main():
    if len(sys.argv) < 2:
        return gui_main()  # start GUI if no args

    cmd = sys.argv[1].lower()
    if cmd not in ("encrypt", "decrypt"):
        print("Usage: python encryption_tool.py (encrypt|decrypt) infile outfile")
        sys.exit(1)
    if len(sys.argv) != 4:
        print("Usage: python encryption_tool.py (encrypt|decrypt) infile outfile")
        sys.exit(1)

    _, _, infile, outfile = sys.argv
    pwd = getpass("Password: ")
    if cmd == "encrypt":
        encrypt_file(infile, outfile, pwd)
    else:
        try:
            decrypt_file(infile, outfile, pwd)
        except ValueError as e:
            print("[-]", e)

# ---------- Minimal Tk GUI ----------
def gui_main():
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except Exception:
        print("Tkinter not available; run with args for CLI.")
        sys.exit(1)

    def pick_in():
        path = filedialog.askopenfilename()
        if path:
            in_entry.delete(0, tk.END); in_entry.insert(0, path)

    def pick_out():
        path = filedialog.asksaveasfilename(defaultextension="")
        if path:
            out_entry.delete(0, tk.END); out_entry.insert(0, path)

    def do_action():
        mode = var.get()
        infile = in_entry.get().strip()
        outfile = out_entry.get().strip()
        pwd = pwd_entry.get()
        if not infile or not outfile or not pwd:
            messagebox.showerror("Error", "Select files and enter password.")
            return
        try:
            if mode == "encrypt":
                encrypt_file(infile, outfile, pwd)
            else:
                decrypt_file(infile, outfile, pwd)
            messagebox.showinfo("Success", f"{mode.title()}ion complete.")
        except Exception as e:
            messagebox.showerror("Failed", str(e))

    root = tk.Tk()
    root.title("AES-256 File Encrypt/Decrypt")
    tk.Label(root, text="Input file").grid(row=0, column=0)
    in_entry = tk.Entry(root, width=50); in_entry.grid(row=0, column=1)
    tk.Button(root, text="Browse", command=pick_in).grid(row=0, column=2)

    tk.Label(root, text="Output file").grid(row=1, column=0)
    out_entry = tk.Entry(root, width=50); out_entry.grid(row=1, column=1)
    tk.Button(root, text="Browse", command=pick_out).grid(row=1, column=2)

    tk.Label(root, text="Password").grid(row=2, column=0)
    pwd_entry = tk.Entry(root, show="*"); pwd_entry.grid(row=2, column=1)

    var = tk.StringVar(value="encrypt")
    tk.Radiobutton(root, text="Encrypt", variable=var, value="encrypt").grid(row=3, column=0)
    tk.Radiobutton(root, text="Decrypt", variable=var, value="decrypt").grid(row=3, column=1)

    tk.Button(root, text="Go", command=do_action).grid(row=4, column=1)
    root.mainloop()

if __name__ == "__main__":
    cli_main()
