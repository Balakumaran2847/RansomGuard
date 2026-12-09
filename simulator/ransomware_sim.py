"""Harmless ransomware *behaviour* simulator for training/testing the detector.

Only touches files inside a marked sandbox directory. Mimics the observable
pattern: read file -> write high-entropy ciphertext -> rename with new extension
-> drop a ransom note. The key is stored in the sandbox so it is fully reversible.
"""
import argparse
import os
import random
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .sandbox import MARKER, assert_sandbox, list_files


def run(sandbox, delay=(0.0, 0.02), ext=".locked", max_files=None, decrypt=False, inplace=False):
    assert_sandbox(sandbox)
    keyfile = os.path.join(sandbox, MARKER)
    if decrypt:
        key = open(keyfile).read().split("KEY=")[-1].strip().encode()
    else:
        key = os.urandom(32).hex().encode()
        open(keyfile, "a").write(f"KEY={key.decode()}\n")
    raw = bytes.fromhex(key.decode())

    def crypt(data, enc):
        # raw AES-256-CTR, nonce prepended: ciphertext is ~8 bits/byte entropy like real ransomware
        nonce = os.urandom(16) if enc else data[:16]
        body = data if enc else data[16:]
        c = Cipher(algorithms.AES(raw), modes.CTR(nonce)).encryptor()
        out = c.update(body) + c.finalize()
        return nonce + out if enc else out
    files = list_files(sandbox)
    random.shuffle(files)
    for i, p in enumerate(files[:max_files]):
        if not inplace:
            is_locked = p.endswith(ext)
            if decrypt != is_locked:
                continue
        data = open(p, "rb").read()
        data = crypt(data, not decrypt)
        with open(p, "wb") as fh:
            fh.write(data)
        if not inplace:
            os.replace(p, p[:-len(ext)] if decrypt else p + ext)
        time.sleep(random.uniform(*delay))
    if not decrypt:
        open(os.path.join(sandbox, "README_RESTORE.txt"), "w").write(
            "SIMULATION: your files were 'encrypted' by a training simulator.\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("sandbox")
    ap.add_argument("--speed", choices=["fast", "medium", "slow"], default="fast")
    ap.add_argument("--decrypt", action="store_true")
    ap.add_argument("--inplace", action="store_true", help="keep filenames (no rename)")
    a = ap.parse_args()
    delays = {"fast": (0.0, 0.01), "medium": (0.03, 0.08), "slow": (0.15, 0.3)}
    run(a.sandbox, delays[a.speed], decrypt=a.decrypt, inplace=a.inplace)
