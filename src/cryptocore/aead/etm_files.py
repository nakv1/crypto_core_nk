"""Потоковые EtM-файлы прежнего формата IV[16] || ciphertext || HMAC[32]."""

from pathlib import Path
from secrets import compare_digest
from tempfile import TemporaryFile

from cryptocore import csprng
from cryptocore.aead import AuthenticationError
from cryptocore.aead.etm import EncryptThenMAC
from cryptocore.file_io import atomic_output, iter_chunks, read_exact
from cryptocore.modes.streaming import CipherStream


def encrypt_file(key_material: bytes, input_path: str | Path, output_path: str | Path,
                 aad=b"", *, exclusive: bool = False) -> None:
    """Генерирует IV, шифрует и аутентифицирует частями, публикует атомарно."""
    cipher = EncryptThenMAC(key_material)
    with atomic_output(output_path, exclusive) as output:
        with Path(input_path).open("rb") as source:
            iv = csprng.generate_random_bytes(16)
            mac = cipher._new_mac(iv)
            stream = CipherStream("ctr", cipher._encryption_key, iv)
            output.write(iv)
            length = 0
            for chunk in iter_chunks(source):
                ciphertext = stream.update(chunk)
                mac.update(ciphertext)
                length += len(ciphertext)
                output.write(ciphertext)
            tail = stream.finalize()
            mac.update(tail)
            length += len(tail)
            output.write(tail)
            output.write(cipher._finish_tag(mac, length, aad))


def decrypt_file(key_material: bytes, input_path: str | Path, output_path: str | Path,
                 aad=b"", *, exclusive: bool = False) -> None:
    """Проверяет MAC копии ciphertext до расшифрования и публикации plaintext."""
    cipher = EncryptThenMAC(key_material)
    with TemporaryFile(mode="w+b") as snapshot:
        with Path(input_path).open("rb") as source:
            iv = read_exact(source, 16)
            if len(iv) != 16:
                raise AuthenticationError("authentication failed")
            mac = cipher._new_mac(iv)
            tail, length = b"", 0
            for chunk in iter_chunks(source):
                pending = tail + chunk
                if len(pending) <= 32:
                    tail = pending
                    continue
                ciphertext, tail = pending[:-32], pending[-32:]
                mac.update(ciphertext)
                snapshot.write(ciphertext)
                length += len(ciphertext)
            if len(tail) != 32 or not compare_digest(cipher._finish_tag(mac, length, aad), tail):
                raise AuthenticationError("authentication failed")
        snapshot.seek(0)
        stream = CipherStream("ctr", cipher._encryption_key, iv, decrypt=True)
        with atomic_output(output_path, exclusive) as output:
            for chunk in iter_chunks(snapshot):
                output.write(stream.update(chunk))
            output.write(stream.finalize())
