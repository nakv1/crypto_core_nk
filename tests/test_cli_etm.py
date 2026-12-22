"""EtM через CLI: независимая композиция, сохранность файлов и потоковый ввод."""

import hashlib
import hmac
from pathlib import Path

import pytest
from Crypto.Cipher import AES

from cryptocore.aead.etm import EncryptThenMAC, derive_key_material
from cryptocore.aead.etm_files import decrypt_file, encrypt_file
from cryptocore.cli import main
from cryptocore.modes.streaming import CipherStream


def material_reference(master):
    def derive(context):
        return hmac.digest(master, context.encode() + b"\x00\x00\x00\x01", "sha256")
    return derive("CryptoCore/EtM/encryption")[:len(master)] + derive("CryptoCore/EtM/authentication")


def arguments(source, output, key, operation="--encrypt", extra=()):
    return ["--algorithm", "aes", "--mode", "etm", operation, "--key", key.hex(),
            "--input", str(source), "--output", str(output), *extra]


@pytest.mark.parametrize("key_size", [16, 32])
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 8191, 8192, 8193, 16411])
@pytest.mark.parametrize("aad_file", [False, True])
def test_cli_etm_matches_independent_composition(key_size, size, aad_file, tmp_path):
    source, encrypted, restored = (tmp_path / name for name in ("source", "encrypted", "restored"))
    key, aad = bytes(range(key_size)), b"metadata\x00"
    data = (bytes(range(256)) * 65)[:size]
    source.write_bytes(data)
    metadata = tmp_path / "metadata"
    metadata.write_bytes(aad)
    extra = ["--aad-file", str(metadata)] if aad_file else ["--aad", aad.hex()]
    assert main(arguments(source, encrypted, key, extra=extra)) == 0
    material = material_reference(key)
    assert derive_key_material(key) == material
    packet = encrypted.read_bytes()
    assert len(packet) == len(data) + 48
    reference = AES.new(material[:-32], AES.MODE_CTR, nonce=b"", initial_value=int.from_bytes(packet[:16], "big"))
    assert packet[16:-32] == reference.encrypt(data)
    framed = (b"CryptoCore-EtM-CTR-HMAC-SHA256-v1\x00" + material[:-32] + packet[:-32] + aad
              + size.to_bytes(8, "big") + len(aad).to_bytes(8, "big"))
    assert packet[-32:] == hmac.new(material[-32:], framed, hashlib.sha256).digest()
    assert EncryptThenMAC(material).decrypt(packet, aad) == data
    assert main(arguments(encrypted, restored, key, "--decrypt", extra)) == 0
    assert restored.read_bytes() == data


@pytest.mark.parametrize("key_size", [16, 32])
@pytest.mark.parametrize("tamper", ["iv", "ciphertext", "tag", "aad", "key", "short", "truncated"])
def test_cli_etm_rejects_before_decryption_and_preserves_output(key_size, tamper, tmp_path, monkeypatch):
    key = bytes(range(key_size))
    source, target = tmp_path / "packet", tmp_path / "result"
    packet = bytearray(EncryptThenMAC(material_reference(key)).encrypt(b"secret", b"aad"))
    aad = b"aad"
    if tamper in ("iv", "ciphertext", "tag"):
        packet[{"iv": 0, "ciphertext": 16, "tag": -1}[tamper]] ^= 1
    elif tamper == "aad":
        aad = b"wrong"
    elif tamper == "key":
        key = bytes([77]) + key[1:]
    elif tamper == "short":
        packet = packet[:15]
    else:
        packet = packet[:-1]
    source.write_bytes(packet)
    target.write_bytes(b"preserve")
    def reject(*args):
        raise AssertionError("must not decrypt before verifying MAC")
    monkeypatch.setattr(CipherStream, "update", reject)
    assert main(arguments(source, target, key, "--decrypt", ["--aad", aad.hex()])) == 1
    assert target.read_bytes() == b"preserve"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["packet", "result"]


def test_etm_file_uses_authenticated_snapshot(tmp_path, monkeypatch):
    key = bytes(range(48))
    source, target = tmp_path / "packet", tmp_path / "result"
    source.write_bytes(EncryptThenMAC(key).encrypt(b"original"))
    original_update = CipherStream.update
    def replace_input(self, data):
        source.write_bytes(b"changed after verification")
        return original_update(self, data)
    monkeypatch.setattr(CipherStream, "update", replace_input)
    decrypt_file(key, source, target)
    assert target.read_bytes() == b"original"


@pytest.mark.parametrize("key_size", [128, 256])
def test_etm_generated_keys_and_same_path(key_size, tmp_path, capsys):
    path = tmp_path / "message"
    path.write_bytes(b"message")
    args = ["--algorithm", "aes", "--mode", "etm", "--key-size", str(key_size),
            "--encrypt", "--input", str(path), "--output", str(path)]
    assert main(args) == 0
    key_hex = capsys.readouterr().out.strip().split()[-1]
    assert len(key_hex) == key_size // 4
    assert main(arguments(path, path, bytes.fromhex(key_hex), "--decrypt")) == 0
    assert path.read_bytes() == b"message"


@pytest.mark.parametrize("extra", [["--iv", "00" * 16], ["--nonce", "00" * 12]])
def test_etm_rejects_external_iv_and_nonce(extra, tmp_path):
    with pytest.raises(SystemExit) as error:
        main(arguments(tmp_path / "missing", tmp_path / "out", bytes(16), extra=extra))
    assert error.value.code == 2


@pytest.mark.parametrize("master", [b"", bytes(24), bytes(48), "text"])
def test_etm_material_rejects_invalid_master(master):
    with pytest.raises((ValueError, TypeError)):
        derive_key_material(master)
@pytest.mark.parametrize("size", [16, 17, 47])
def test_etm_file_rejects_missing_tag_without_output(size, tmp_path):
    source, target = tmp_path / "source", tmp_path / "result"
    source.write_bytes(bytes(size))
    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_file(bytes(48), source, target)
    assert not target.exists()


def test_etm_aad_read_failure_preserves_output(tmp_path):
    source, target = tmp_path / "source", tmp_path / "result"
    source.write_bytes(b"message")
    target.write_bytes(b"preserve")
    def bad_aad():
        yield b"first"
        raise OSError("AAD unavailable")
    with pytest.raises(OSError, match="AAD unavailable"):
        encrypt_file(bytes(48), source, target, bad_aad())
    assert target.read_bytes() == b"preserve"
    assert list(tmp_path.glob(".cryptocore-*")) == []
