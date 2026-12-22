"""Потоковые собственные AES-режимы с ограниченным буфером последнего блока."""

from typing import BinaryIO

from cryptocore.aes import AESBlockCipher, BLOCK_SIZE
from cryptocore.file_io import iter_chunks
from cryptocore.modes._utils import validate_iv, xor_bytes
from cryptocore.padding import pad, unpad

MODES = ("ecb", "cbc", "cfb", "ofb", "ctr")


class InputReadError(OSError):
    """Ошибка чтения источника, отличимая от отказа записи результата."""


def _chunks(source):
    """Сохраняет происхождение ошибки чтения при потоковом преобразовании."""
    try:
        yield from iter_chunks(source)
    except OSError as error:
        raise InputReadError(str(error)) from error


class CipherStream:
    """Сохраняет цепочку/счётчик между частями; PKCS#7 применяется один раз."""

    def __init__(self, mode: str, key: bytes, iv: bytes | None = None, *, decrypt: bool = False) -> None:
        """Проверяет режим, ключ и IV; буфер содержит не более 31 байта."""
        if mode not in MODES:
            raise ValueError("unsupported streaming AES mode")
        self._aes = AESBlockCipher(key)
        if mode == "ecb":
            if iv is not None:
                raise ValueError("ECB does not use an IV")
        else:
            if iv is None:
                raise ValueError("IV must be exactly 16 bytes")
            validate_iv(iv)
        self._mode = mode
        self._decrypt = decrypt
        self._feedback = b"" if iv is None else bytes(iv)
        self._counter = int.from_bytes(self._feedback, "big") if mode == "ctr" else 0
        self._pending = b""
        self._finalized = False

    def _block(self, block: bytes) -> bytes:
        """Преобразует блок или последний неполный сегмент потокового режима."""
        if self._mode == "ecb":
            return self._aes.decrypt_block(block) if self._decrypt else self._aes.encrypt_block(block)
        if self._mode == "cbc":
            if self._decrypt:
                result = xor_bytes(self._aes.decrypt_block(block), self._feedback)
                self._feedback = block
            else:
                result = self._aes.encrypt_block(xor_bytes(block, self._feedback))
                self._feedback = result
            return result
        if self._mode == "ctr":
            stream = self._aes.encrypt_block(self._counter.to_bytes(BLOCK_SIZE, "big"))
            self._counter = (self._counter + 1) % (1 << 128)
        else:
            stream = self._aes.encrypt_block(self._feedback)
            if self._mode == "ofb":
                self._feedback = stream
        result = xor_bytes(block, stream[:len(block)])
        if self._mode == "cfb":
            self._feedback = block if self._decrypt else result
        return result

    def update(self, data: bytes) -> bytes:
        """Преобразует полные блоки; последний блок ECB/CBC decrypt удерживается."""
        if self._finalized:
            raise ValueError("AES stream is already finalized")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        pending = self._pending + bytes(data)
        end = len(pending) // BLOCK_SIZE * BLOCK_SIZE
        if self._decrypt and self._mode in ("ecb", "cbc"):
            end = max(0, end - BLOCK_SIZE)
        result = bytearray()
        for offset in range(0, end, BLOCK_SIZE):
            result.extend(self._block(pending[offset:offset + BLOCK_SIZE]))
        self._pending = pending[end:]
        return bytes(result)

    def finalize(self) -> bytes:
        """Завершает поток и проверяет длину/дополнение до публикации файла."""
        if self._finalized:
            raise ValueError("AES stream is already finalized")
        self._finalized = True
        tail, self._pending = self._pending, b""
        if self._mode in ("ecb", "cbc"):
            if self._decrypt:
                if len(tail) != BLOCK_SIZE:
                    from cryptocore.modes import cbc, ecb
                    error = ecb.CiphertextLengthError if self._mode == "ecb" else cbc.CiphertextLengthError
                    raise error("ciphertext length must be a positive multiple of 16 bytes")
                return unpad(self._block(tail))
            return self._block(pad(tail))
        return self._block(tail) if tail else b""


def transform_stream(source: BinaryIO, output: BinaryIO, mode: str, key: bytes,
                     iv: bytes | None = None, *, decrypt: bool = False) -> None:
    """Читает источник частями по 8192 байта, записывая преобразованный поток."""
    cipher = CipherStream(mode, key, iv, decrypt=decrypt)
    for chunk in _chunks(source):
        output.write(cipher.update(chunk))
    output.write(cipher.finalize())
