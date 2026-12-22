"""Показ восьми спринтов через реальные CLI-процессы, с паузами по Enter."""

import hashlib
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptocore.cli import _ArgumentParser
from cryptocore.kdf import derive_key


PROJECT_ROOT = Path(__file__).resolve().parents[2]
KEY128 = "2b7e151628aed2a6abf7158809cf4f3c"
KEY256 = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
MAC_KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
MESSAGE = b"CryptoCore defense demonstration\n"


def _run(arguments: list[str], directory: Path, expected: int = 0) -> str:
    """Показывает команду, запускает Python окружения и проверяет код возврата."""
    print("> " + subprocess.list2cmdline(["python", *arguments]), flush=True)
    result = subprocess.run(
        [sys.executable, *arguments], cwd=directory,
        env={**os.environ, "PYTHONUTF8": "1"},
        capture_output=True, encoding="utf-8", check=False,
    )
    if result.stdout:
        print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", flush=True)
    if result.returncode != expected:
        raise RuntimeError(f"код завершения {result.returncode}, ожидался {expected}")
    return result.stdout


def _cli(directory: Path, *arguments: str, expected: int = 0) -> str:
    """Запускает установленный CLI как модуль тем же интерпретатором."""
    return _run(["-m", "cryptocore", *arguments], directory, expected)


def _same(directory: Path, restored: str) -> None:
    """Сообщает об успехе только после сравнения всех байтов файлов."""
    if (directory / "message.txt").read_bytes() != (directory / restored).read_bytes():
        raise RuntimeError(f"файл {restored} отличается от исходного")
    print(f"[OK] message.txt и {restored} совпадают побайтово", flush=True)


def _step(number: int, title: str, pause: bool) -> None:
    """Выделяет спринт и при необходимости ждёт ведущего демонстрации."""
    print(f"\n=== Спринт {number}: {title} ===", flush=True)
    if pause:
        input("Нажмите Enter для запуска этого шага: ")


def _show(directory: Path, pause: bool, full_tests: bool) -> None:
    """Проверяет полный цикл, независимые ответы и ожидаемые отказы CLI."""
    (directory / "message.txt").write_bytes(MESSAGE)
    print(f"Учебные файлы: {directory}", flush=True)

    _step(1, "CLI и AES-ECB", pause)
    _cli(directory, "--help")
    print("Исходный текст:", MESSAGE.decode("ascii"), end="", flush=True)
    _cli(directory, "--algorithm", "aes", "--mode", "ecb", "--encrypt",
         "--key", KEY128, "--input", "message.txt", "--output", "ecb.enc")
    _cli(directory, "--algorithm", "aes", "--mode", "ecb", "--decrypt",
         "--key", KEY128, "--input", "ecb.enc", "--output", "ecb.dec")
    _same(directory, "ecb.dec")
    print("Восстановленный текст:", (directory / "ecb.dec").read_text(), end="", flush=True)

    _step(2, "CBC, CFB, OFB, CTR и IV", pause)
    for mode in ("cbc", "cfb", "ofb", "ctr"):
        _cli(directory, "--algorithm", "aes", "--mode", mode, "--encrypt",
             "--key", KEY128, "--input", "message.txt", "--output", f"{mode}.enc")
        _cli(directory, "--algorithm", "aes", "--mode", mode, "--decrypt",
             "--key", KEY128, "--input", f"{mode}.enc", "--output", f"{mode}.dec")
        _same(directory, f"{mode}.dec")
        print(f"IV {mode}: {(directory / f'{mode}.enc').read_bytes()[:16].hex()}", flush=True)

    _step(3, "случайные ключи AES-128 и AES-256", pause)
    for size in (128, 256):
        size_argument = ("--key-size", "256") if size == 256 else ()
        output = _cli(directory, "--algorithm", "aes", "--mode", "ctr", "--encrypt",
                      *size_argument, "--input", "message.txt", "--output", f"random{size}.enc")
        key = output.split()[-1]
        if len(bytes.fromhex(key)) != size // 8:
            raise RuntimeError("неожиданный размер сгенерированного ключа")
        _cli(directory, "--algorithm", "aes", "--mode", "ctr", "--decrypt",
             "--key", key, "--input", f"random{size}.enc", "--output", f"random{size}.dec")
        _same(directory, f"random{size}.dec")

    _step(4, "SHA-256 и SHA3-256", pause)
    for algorithm, reference in (("sha256", hashlib.sha256), ("sha3-256", hashlib.sha3_256)):
        output = _cli(directory, "dgst", "--algorithm", algorithm, "--input", "message.txt")
        if output.split()[0] != reference(MESSAGE).hexdigest():
            raise RuntimeError(f"{algorithm} не совпадает с независимым эталоном hashlib")
        print(f"[OK] {algorithm} совпал с независимым эталоном hashlib", flush=True)

    _step(5, "HMAC, CMAC и изменение сообщения", pause)
    _cli(directory, "dgst", "--hmac", "--key", MAC_KEY, "--input", "message.txt", "--output", "message.hmac")
    _cli(directory, "dgst", "--hmac", "--key", MAC_KEY, "--input", "message.txt", "--verify", "message.hmac")
    changed = bytearray(MESSAGE)
    changed[0] ^= 1
    (directory / "changed.txt").write_bytes(changed)
    print("Изменён один бит сообщения; ожидается отказ проверки HMAC", flush=True)
    _cli(directory, "dgst", "--hmac", "--key", MAC_KEY, "--input", "changed.txt", "--verify", "message.hmac", expected=1)
    _cli(directory, "dgst", "--cmac", "--key", KEY128, "--input", "message.txt", "--output", "message.cmac")
    _cli(directory, "dgst", "--cmac", "--key", KEY128, "--input", "message.txt", "--verify", "message.cmac")

    _step(6, "AES-256 GCM, AAD и Encrypt-then-MAC", pause)
    for mode in ("gcm", "etm"):
        base = ("--algorithm", "aes", "--mode", mode, "--key", KEY256)
        _cli(directory, *base, "--encrypt", "--aad", "686561646572", "--input", "message.txt", "--output", f"message.{mode}")
        _cli(directory, *base, "--decrypt", "--aad", "686561646572", "--input", f"message.{mode}", "--output", f"{mode}.dec")
        _same(directory, f"{mode}.dec")
        print("Неверный AAD; ожидается отказ без создания открытого текста", flush=True)
        _cli(directory, *base, "--decrypt", "--aad", "00", "--input", f"message.{mode}", "--output", f"rejected.{mode}", expected=1)
        if (directory / f"rejected.{mode}").exists():
            raise RuntimeError("при отказе аутентификации создан выходной файл")
        changed = bytearray((directory / f"message.{mode}").read_bytes())
        changed[-1] ^= 1
        (directory / f"changed.{mode}").write_bytes(changed)
        print("Изменён тег; ожидается отказ с сохранением прежнего результата", flush=True)
        _cli(directory, *base, "--decrypt", "--aad", "686561646572", "--input", f"changed.{mode}", "--output", f"{mode}.dec", expected=1)
        _same(directory, f"{mode}.dec")
        print(f"[OK] {mode}: оба ожидаемых отказа проверены", flush=True)

    _step(7, "PBKDF2 и ключи назначения", pause)
    salt = "000102030405060708090a0b0c0d0e0f"
    _cli(directory, "derive", "--password", "Demo-password-123", "--salt", salt,
         "--iterations", "100000", "--length", "32", "--output", "master.key")
    master = (directory / "master.key").read_bytes()
    reference = hashlib.pbkdf2_hmac("sha256", b"Demo-password-123", bytes.fromhex(salt), 100000, 32)
    if master != reference:
        raise RuntimeError("PBKDF2 не совпадает с независимым эталоном hashlib")
    encryption = derive_key(master, "encryption", 32)
    authentication = derive_key(master, "authentication", 32)
    if len(encryption) != 32 or len(authentication) != 32 or encryption == authentication:
        raise RuntimeError("неверное разделение ключей назначения")
    print("[OK] PBKDF2 совпал с hashlib; ключи encryption/authentication различаются", flush=True)

    _step(8, "известные ответы и совместимость с OpenSSL", pause)
    tests = ["-m", "pytest", "-q"]
    if full_tests:
        tests += ["--cov", "--cov-report=term-missing"]
    else:
        tests += ["tests/test_aes.py", "tests/test_csprng.py", "tests/test_openssl_compatibility.py",
                  "tests/test_gcm_openssl.py", "tests/test_kdf_openssl.py"]
    _run(tests, PROJECT_ROOT)
    print("Документация: README.md, docs/API.md, docs/USERGUIDE.md, TESTING.md", flush=True)


def main(argv: Sequence[str] | None = None) -> int:
    """Запускает автоматический показ либо показ с паузами между спринтами."""
    parser = _ArgumentParser(
        prog="python docs/examples/defense.py",
        description="Демонстрация всех восьми спринтов на учебных данных.",
    )
    parser.add_argument("--pause", action="store_true", help="ждать Enter перед каждым спринтом")
    parser.add_argument("--full-tests", action="store_true", help="в спринте 8 запустить полный набор с покрытием")
    args = parser.parse_args(argv)
    try:
        with TemporaryDirectory(prefix="cryptocore-defense-") as temporary:
            _show(Path(temporary), args.pause, args.full_tests)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"[ERROR] Демонстрация остановлена: {error}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nДемонстрация прервана.", file=sys.stderr)
        return 130
    print("\n[OK] Все восемь спринтов показаны; временные учебные файлы удалены.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
