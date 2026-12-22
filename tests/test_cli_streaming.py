"""Потоковый ввод всех AES-команд и атомарная публикация результатов CLI."""

import os
from pathlib import Path

import pytest

from cryptocore.cli import main

MODES = ["ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm"]
KEY = bytes(range(32)).hex()


@pytest.mark.parametrize("mode", MODES)
def test_cli_never_reads_whole_cipher_file(mode, tmp_path, monkeypatch):
    source, packet, restored = (tmp_path / name for name in ("source", "packet", "restored"))
    data = bytes(range(256)) * 65 + b"tail"
    source.write_bytes(data)
    original_open = Path.open
    reads = []
    class Bounded:
        def __init__(self, stream):
            self.stream = stream
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.close()
        def close(self):
            self.stream.close()
        def read(self, size=-1):
            assert 0 < size <= 8192
            reads.append(size)
            return self.stream.read(min(size, 13))
    def bounded_open(path, mode="r", *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        return Bounded(stream) if mode == "rb" else stream
    monkeypatch.setattr(Path, "open", bounded_open)
    base = ["--algorithm", "aes", "--mode", mode, "--key", KEY]
    assert main([*base, "--encrypt", "--input", str(source), "--output", str(packet)]) == 0
    assert main([*base, "--decrypt", "--input", str(packet), "--output", str(restored)]) == 0
    monkeypatch.undo()
    assert reads and max(reads) <= 8192
    assert restored.read_bytes() == data


@pytest.mark.parametrize("operation", [*MODES, "sha256", "sha3-256", "hmac", "cmac", "derive"])
def test_every_cli_output_is_atomic_on_publication_failure(operation, tmp_path, monkeypatch):
    source, target = tmp_path / "source", tmp_path / "result"
    source.write_bytes(b"message")
    target.write_bytes(b"preserve")
    if operation in MODES:
        arguments = ["--algorithm", "aes", "--mode", operation, "--key", KEY, "--encrypt"]
    elif operation == "derive":
        arguments = ["derive", "--password", "public test", "--iterations", "1"]
    else:
        arguments = ["dgst", "--input", str(source)]
        arguments += (["--" + operation, "--key", KEY] if operation in ("hmac", "cmac")
                      else ["--algorithm", operation])
    if operation in MODES:
        arguments += ["--input", str(source)]
    def fail(*args):
        raise OSError("publication failed")
    monkeypatch.setattr(os, "replace", fail)
    assert main([*arguments, "--output", str(target)]) == 1
    assert target.read_bytes() == b"preserve"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["result", "source"]


@pytest.mark.parametrize("mode", MODES)
def test_all_modes_reject_automatic_output_races(mode, tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.write_bytes(b"message")
    target = Path(str(source) + ".enc")
    original_link = os.link
    def race(temporary, destination):
        Path(destination).write_bytes(b"competing result")
        original_link(temporary, destination)
    monkeypatch.setattr(os, "link", race)
    assert main(["--algorithm", "aes", "--mode", mode, "--key", KEY,
                 "--encrypt", "--input", str(source)]) == 1
    assert target.read_bytes() == b"competing result"
    assert list(tmp_path.glob(".cryptocore-*")) == []
@pytest.mark.parametrize("mode", ["ecb", "cbc"])
@pytest.mark.parametrize("operation", ["--encrypt", "--decrypt"])
def test_input_read_error_after_first_chunk_preserves_output(mode, operation, tmp_path, monkeypatch, capsys):
    source, target = tmp_path / "source", tmp_path / "result"
    source.write_bytes(bytes(16384))
    target.write_bytes(b"preserve")
    original_open = Path.open
    class FailedRead:
        def __init__(self, stream):
            self.stream = stream
            self.calls = 0
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.close()
        def close(self):
            self.stream.close()
        def read(self, size):
            self.calls += 1
            if self.calls > 1:
                raise OSError("read failed")
            return self.stream.read(size)
    def failed_open(path, mode="r", *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        return FailedRead(stream) if path == source and mode == "rb" else stream
    monkeypatch.setattr(Path, "open", failed_open)
    assert main(["--algorithm", "aes", "--mode", mode, "--key", KEY, operation,
                 "--input", str(source), "--output", str(target)]) == 1
    assert "не удалось прочитать входной файл" in capsys.readouterr().err
    assert target.read_bytes() == b"preserve"
    assert list(tmp_path.glob(".cryptocore-*")) == []
