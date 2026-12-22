"""Финальные проверки ошибок I/O, формы бинарных буферов и демонстрации."""

import hashlib
import importlib.util
import io
from pathlib import Path
import runpy

import pytest

from cryptocore import cli, file_io
from cryptocore.aead import AuthenticationError
from cryptocore.aead.etm import EncryptThenMAC
from cryptocore.aead.files import decrypt_file
from cryptocore.hash import SHA256, SHA3_256
from cryptocore.mac import CMAC
from cryptocore.modes import gcm


@pytest.mark.parametrize("shape", ["strided", "words", "matrix"])
@pytest.mark.parametrize("factory", [SHA256, SHA3_256, lambda: CMAC(bytes(16))],
                         ids=["sha256", "sha3", "cmac"])
def test_binary_buffer_shapes(factory, shape):
    data = bytes(range(128))
    if shape == "strided":
        view = memoryview(data)[::2]
    elif shape == "words":
        view = memoryview(data).cast("I")
    else:
        view = memoryview(data).cast("B", (8, 16))
    actual, expected = factory(), factory()
    actual.update(view)
    expected.update(view.tobytes())
    assert actual.digest() == expected.digest()


@pytest.mark.parametrize("operation", ["encrypt", "dgst"])
@pytest.mark.parametrize("exception", [PermissionError, OSError])
def test_cli_read_failures_preserve_output(tmp_path, monkeypatch, capsys, operation, exception):
    source, target = tmp_path / "source", tmp_path / "target"
    target.write_bytes(b"preserve")

    def fail(*_args, **_kwargs):
        raise exception("simulated read failure")

    if operation == "encrypt":
        monkeypatch.setattr(Path, "open", fail)
        arguments = ["--algorithm", "aes", "--mode", "cbc", "--encrypt"]
    else:
        monkeypatch.setattr(Path, "open", fail)
        arguments = ["dgst", "--algorithm", "sha256"]
    assert cli.main([*arguments, "--input", str(source), "--output", str(target)]) == 1
    assert capsys.readouterr().err.startswith("ошибка:")
    monkeypatch.undo()
    assert target.read_bytes() == b"preserve"


@pytest.mark.parametrize("operation", ["encrypt", "dgst"])
@pytest.mark.parametrize("exception", [PermissionError, OSError])
def test_cli_write_failures(tmp_path, monkeypatch, capsys, operation, exception):
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(b"data")
    target.write_bytes(b"preserve")

    def fail(*_args):
        raise exception("simulated write failure")

    monkeypatch.setattr(file_io.os, "replace", fail)
    arguments = (["dgst", "--algorithm", "sha256"] if operation == "dgst" else
                 ["--algorithm", "aes", "--mode", "ecb", "--encrypt", "--key", "ab" * 16])
    assert cli.main([*arguments, "--input", str(source), "--output", str(target)]) == 1
    assert "ошибка:" in capsys.readouterr().err
    assert target.read_bytes() == b"preserve"


@pytest.mark.parametrize("exclusive", [False, True])
def test_atomic_output_preserves_result_on_publication_failure(tmp_path, monkeypatch, exclusive):
    target = tmp_path / "target"
    target.write_bytes(b"original")

    def fail(*_args):
        raise PermissionError("publication denied")

    monkeypatch.setattr(file_io.os, "link" if exclusive else "replace", fail)
    with pytest.raises(PermissionError, match="publication denied"):
        with file_io.atomic_output(target, exclusive=exclusive) as output:
            output.write(b"new value")
    assert target.read_bytes() == b"original"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["target"]


def test_atomic_output_preserves_result_on_body_failure(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"original")
    with pytest.raises(OSError, match="disk full"):
        with file_io.atomic_output(target) as output:
            output.write(b"partial")
            raise OSError("disk full")
    assert target.read_bytes() == b"original"
    assert list(tmp_path.glob(".cryptocore-*")) == []


def test_exclusive_write_retains_original_exception_if_cleanup_fails(tmp_path, monkeypatch):
    target = tmp_path / "target"

    class FailedWrite(io.BytesIO):
        def write(self, data):
            raise OSError("disk full")

    def fail_unlink(*_args, **_kwargs):
        raise PermissionError("cleanup denied")

    original_fdopen = file_io.os.fdopen
    def failed_output(descriptor, *args):
        original_fdopen(descriptor, *args).close()
        return FailedWrite()
    monkeypatch.setattr(file_io.os, "fdopen", failed_output)
    monkeypatch.setattr(Path, "unlink", fail_unlink)
    with pytest.raises(OSError, match="disk full"):
        file_io.write_file_exclusive(target, b"data")


@pytest.mark.parametrize("size", [12, 13, 27])
def test_truncated_gcm_file_preserves_output(tmp_path, size):
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(bytes(size))
    target.write_bytes(b"original")
    with pytest.raises(AuthenticationError):
        decrypt_file(bytes(16), source, target)
    assert target.read_bytes() == b"original"


@pytest.mark.parametrize("x,y", [(-1, 0), (0, -1), (1 << 128, 0), (0, 1 << 128)])
def test_gf_rejects_values_outside_field(x, y):
    with pytest.raises(ValueError):
        gcm.multiply_gf(x, y)


def test_ghash_rejects_invalid_key_and_incomplete_field():
    with pytest.raises(ValueError):
        gcm.GHASH(bytes(15))
    state = gcm.GHASH(bytes(16))
    state.update(b"incomplete")
    with pytest.raises(ValueError, match="padded"):
        state.digest()
    state.pad()
    assert state.digest() == bytes(16)


def test_nonce_type_and_short_packet_are_rejected():
    with pytest.raises(TypeError):
        # noinspection PyTypeChecker
        gcm.GCM(bytes(16), "text nonce")
    with pytest.raises(AuthenticationError):
        gcm.GCM(bytes(16)).decrypt(bytes(27))
    with pytest.raises(TypeError):
        # noinspection PyTypeChecker
        EncryptThenMAC("text key")


@pytest.mark.parametrize("shape", ["bytes", "words", "matrix", "strided"])
def test_etm_key_material_is_measured_in_bytes(shape):
    material = bytes(range(48))
    if shape == "words":
        view = memoryview(material).cast("I")
    elif shape == "matrix":
        view = memoryview(material).cast("B", (6, 8))
    elif shape == "strided":
        doubled = bytes(byte for value in material for byte in (value, 0))
        view = memoryview(doubled)[::2]
    else:
        view = material
    cipher = EncryptThenMAC(view)
    packet = cipher.encrypt(b"message", b"header")
    assert EncryptThenMAC(material).decrypt(packet, b"header") == b"message"


def test_etm_rejects_48_elements_that_are_not_48_bytes():
    view = memoryview(bytes(192)).cast("I")
    assert len(view) == 48
    with pytest.raises(ValueError, match="48 or 64 bytes"):
        EncryptThenMAC(view)


def test_module_entrypoint_uses_process_arguments(tmp_path, monkeypatch, capsys):
    source = tmp_path / "source"
    source.write_bytes(b"abc")
    monkeypatch.setattr("sys.argv", ["cryptocore", "dgst", "--algorithm", "sha256", "--input", str(source)])
    with pytest.raises(SystemExit) as result:
        runpy.run_module("cryptocore", run_name="__main__")
    assert result.value.code == 0
    assert capsys.readouterr().out.startswith(hashlib.sha256(b"abc").hexdigest())


def test_documented_demo(capsys):
    path = Path(__file__).resolve().parents[1] / "docs" / "examples" / "demo.py"
    specification = importlib.util.spec_from_file_location("cryptocore_demo", path)
    assert specification is not None and specification.loader is not None
    demo = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(demo)
    assert demo.main() == 0
    output = capsys.readouterr().out
    assert "Изменённый шифротекст отклонён" in output
    assert "HMAC обнаружил изменение сообщения" in output
    assert "Неверный AAD отклонён" in output
