"""Измеряет AES-режимы в процессе и проверяет результат через PyCryptodome."""

import argparse
import json
import platform
from importlib.metadata import version
from pathlib import Path
from statistics import median
from time import perf_counter
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cryptocore.csprng import generate_random_bytes
from cryptocore.modes import cbc, cfb, ctr, ecb, gcm, ofb

MODES = {"ecb": ecb, "cbc": cbc, "cfb": cfb, "ofb": ofb, "ctr": ctr, "gcm": gcm}


def _positive(value: str) -> int:
    """Преобразует положительное количество МиБ или повторов."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a positive integer") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _reference(mode: str, key: bytes, iv: bytes, data: bytes) -> bytes:
    """Возвращает независимый ciphertext (для GCM с полным тегом)."""
    if mode == "ecb":
        cipher = AES.new(key, AES.MODE_ECB)
    elif mode == "cfb":
        cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
    elif mode == "ctr":
        cipher = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=int.from_bytes(iv, "big"))
    elif mode == "gcm":
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return ciphertext + tag
    elif mode == "cbc":
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    elif mode == "ofb":
        cipher = AES.new(key, AES.MODE_OFB, iv=iv)
    else:
        raise ValueError(f"unsupported mode: {mode}")
    return cipher.encrypt(pad(data, 16) if mode in ("ecb", "cbc") else data)


def main(argv: list[str] | None = None) -> int:
    """Измеряет медиану и все повторы, исключая генерацию IV и эталон из таймера."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", type=_positive, nargs="+", default=[1], metavar="MIB")
    parser.add_argument("--repeats", type=_positive, default=3)
    parser.add_argument("--key-size", type=int, choices=[128, 256], default=128)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args(argv)
    measurements: list[dict[str, Any]] = []
    report: dict[str, Any] = {"python": platform.python_version(), "platform": platform.platform(),
              "pycryptodome": version("pycryptodome"), "repeats": args.repeats,
              "key_size_bits": args.key_size,
              "scope": "in-process; setup included; reference and random generation excluded",
              "measurements": measurements}
    try:
        key = generate_random_bytes(args.key_size // 8)
        print("mode | MiB | encrypt MiB/s | decrypt MiB/s | reference matched", flush=True)
        for size in args.sizes:
            data = bytes(range(256)) * (size * 1024 * 1024 // 256)
            for name, mode in MODES.items():
                samples = {"encrypt": [], "decrypt": []}
                for _ in range(args.repeats):
                    iv = generate_random_bytes(12 if name == "gcm" else 16)
                    parameters = (key,) if name == "ecb" else (key, iv)
                    started = perf_counter()
                    ciphertext = mode.encrypt(*parameters, data)
                    samples["encrypt"].append(perf_counter() - started)
                    if ciphertext != _reference(name, key, iv, data):
                        raise RuntimeError(f"{name}: ciphertext differs from PyCryptodome")
                    started = perf_counter()
                    plaintext = mode.decrypt(*parameters, ciphertext)
                    samples["decrypt"].append(perf_counter() - started)
                    if plaintext != data:
                        raise RuntimeError(f"{name}: plaintext mismatch")
                row: dict[str, Any] = {"mode": name, "size_mib": size, "reference_matched": True}
                for operation, seconds in samples.items():
                    row[f"{operation}_seconds"] = seconds
                    row[f"{operation}_median_seconds"] = median(seconds)
                    row[f"{operation}_mib_per_second"] = size / median(seconds)
                measurements.append(row)
                print(f"{name} | {size} | {row['encrypt_mib_per_second']:.3f} | "
                      f"{row['decrypt_mib_per_second']:.3f} | yes", flush=True)
        if args.json_output is not None:
            args.json_output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"error: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
