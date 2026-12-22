"""Исполняемая демонстрация CLI: KDF, GCM, EtM, HMAC и отказы при подмене."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptocore.cli import main as cli
from cryptocore.kdf import derive_key


def _run(arguments: list[str], expected: int = 0) -> str:
    """Проверяет exit code, удерживая секретный stdout внутри сценария."""
    output, errors = StringIO(), StringIO()
    with redirect_stdout(output), redirect_stderr(errors):
        status = cli(arguments)
    if status != expected:
        raise RuntimeError(f"неожиданный код завершения CLI: {status}, ожидался {expected}")
    return output.getvalue()


def main() -> int:
    """Показывает полный цикл на временных синтетических данных."""
    with TemporaryDirectory(prefix="cryptocore-demo-") as directory:
        root = Path(directory)
        source, encrypted, restored = (root / name for name in
                                       ("message.bin", "message.gcm", "restored.bin"))
        message = "CryptoCore: демонстрация\n".encode() + bytes(range(256))
        source.write_bytes(message)
        result = _run(["derive", "--password", "public-demo-password",
                       "--salt", "000102030405060708090a0b0c0d0e0f",
                       "--iterations", "1000", "--length", "32"])
        master = bytes.fromhex(result.split()[0])
        mac_key = derive_key(master, "demo/authentication", 32).hex()
        print("[OK] PBKDF2 и отдельные ключи назначения (учебный пароль)")

        for key_size in (128, 256):
            aes_key = derive_key(master, f"demo/encryption/aes-{key_size}", key_size // 8).hex()
            base = ["--algorithm", "aes", "--mode", "gcm", "--key", aes_key,
                    "--aad", b"demo-v1".hex()]
            _run([*base, "--encrypt", "--input", str(source), "--output", str(encrypted)])
            _run([*base, "--decrypt", "--input", str(encrypted), "--output", str(restored)])
            if restored.read_bytes() != message:
                raise RuntimeError("исходные и восстановленные данные GCM не совпадают")
            print(f"[OK] AES-{key_size}-GCM шифрование, проверка подлинности и побайтовое восстановление")

        print("[OK] SHA-256:", _run(["dgst", "--algorithm", "sha256",
                                     "--input", str(source)]).split()[0])
        mac_path = root / "message.hmac"
        mac = ["dgst", "--hmac", "--key", mac_key, "--input", str(source)]
        _run([*mac, "--output", str(mac_path)])
        _run([*mac, "--verify", str(mac_path)])
        print("[OK] Создание и проверка HMAC")

        changed = bytearray(encrypted.read_bytes())
        changed[12] ^= 1  # первый байт ciphertext, после nonce
        tampered = root / "tampered.gcm"
        tampered.write_bytes(changed)
        sentinel = b"existing output must survive"
        restored.write_bytes(sentinel)
        _run([*base, "--decrypt", "--input", str(tampered),
              "--output", str(restored)], expected=1)
        if restored.read_bytes() != sentinel:
            raise RuntimeError("при отказе аутентификации изменился существующий выходной файл")
        print("[OK] Изменённый шифротекст отклонён; существующий выходной файл сохранён")

        absent = root / "must-not-exist.bin"
        wrong_aad = [*base[:-1], b"wrong".hex()]
        _run([*wrong_aad, "--decrypt", "--input", str(encrypted),
              "--output", str(absent)], expected=1)
        if absent.exists():
            raise RuntimeError("при неверном AAD создан файл открытого текста")
        print("[OK] Неверный AAD отклонён; файл открытого текста не создан")

        etm_master = derive_key(master, "demo/etm-master", 32).hex()
        etm_base = ["--algorithm", "aes", "--mode", "etm", "--key", etm_master,
                    "--aad", b"demo-v1".hex()]
        etm_file = root / "message.etm"
        _run([*etm_base, "--encrypt", "--input", str(source), "--output", str(etm_file)])
        _run([*etm_base, "--decrypt", "--input", str(etm_file), "--output", str(restored)])
        if restored.read_bytes() != message:
            raise RuntimeError("исходные и восстановленные данные EtM не совпадают")
        changed = bytearray(etm_file.read_bytes())
        changed[16] ^= 1
        etm_file.write_bytes(changed)
        restored.write_bytes(sentinel)
        _run([*etm_base, "--decrypt", "--input", str(etm_file),
              "--output", str(restored)], expected=1)
        if restored.read_bytes() != sentinel:
            raise RuntimeError("при отказе аутентификации EtM изменился существующий выходной файл")
        print("[OK] AES-256 EtM: восстановление и отказ при подмене; существующий выходной файл сохранён")

        source.write_bytes(message[:-1] + bytes([message[-1] ^ 1]))
        _run([*mac, "--verify", str(mac_path)], expected=1)
        print("[OK] HMAC обнаружил изменение сообщения")
    print("Демонстрация завершена; временные файлы удалены.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
