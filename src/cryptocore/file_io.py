"""Чтение и запись бинарных файлов."""

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path


def iter_chunks(stream, chunk_size: int = 8192):
    """Последовательное чтение непустых частей потока."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    while True:
        chunk = stream.read(chunk_size)
        if chunk == b"":
            return
        yield chunk


def read_file(path: str | Path) -> bytes:
    """Чтение всего файла в виде байтов."""
    with Path(path).open("rb") as input_file:
        return input_file.read()


def write_file(path: str | Path, data: bytes) -> None:
    """Атомарная запись байтов с сохранением прежнего файла при ошибке."""
    with atomic_output(path) as output_file:
        output_file.write(data)


def write_file_exclusive(path: str | Path, data: bytes) -> None:
    """Атомарная публикация байтов только по свободному пути."""
    with atomic_output(path, exclusive=True) as output_file:
        output_file.write(data)


def read_exact(stream, size: int) -> bytes:
    """Читает до size байт заголовка, продолжая короткие чтения до EOF."""
    if size < 0:
        raise ValueError("size must not be negative")
    result = bytearray()
    while len(result) < size:
        part = stream.read(size - len(result))
        if not part:
            break
        result.extend(part)
    return bytes(result)


@contextmanager
def atomic_output(path: str | Path, exclusive: bool = False):
    """Публикует готовый файл целиком; при ошибке сохраняет прежний результат.

    Временный файл расположен рядом с результатом. Для exclusive используется
    hard link: существующий путь не перезаписывается даже при гонке процессов.
    """
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".cryptocore-", dir=path.parent)
    failed = False
    try:
        with os.fdopen(descriptor, "wb") as output:
            yield output
        if exclusive:
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
    except BaseException:
        failed = True
        raise
    finally:
        try:
            Path(temporary).unlink(missing_ok=True)
        except OSError:
            if not failed:
                raise
