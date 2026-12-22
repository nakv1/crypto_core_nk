"""Независимые ответы AES при произвольных границах частей потока."""

import io

import pytest
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cryptocore.modes.streaming import CipherStream, transform_stream


@pytest.mark.parametrize("mode", ["ecb", "cbc", "cfb", "ofb", "ctr"])
@pytest.mark.parametrize("key_size", [16, 32])
@pytest.mark.parametrize("chunk_size", [1, 3, 15, 16, 17, 8192])
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32, 8193])
def test_stream_matches_independent_cipher(mode, key_size, chunk_size, length):
    key, iv = bytes(range(key_size)), bytes(range(16))
    data = (bytes(range(256)) * 33)[:length]
    options = {}
    if mode == "ctr":
        options = {"nonce": b"", "initial_value": int.from_bytes(iv, "big")}
    elif mode != "ecb":
        options = {"iv": iv}
        if mode == "cfb":
            options["segment_size"] = 128
    reference = AES.new(key, getattr(AES, "MODE_" + mode.upper()), **options)
    expected = reference.encrypt(pad(data, 16) if mode in ("ecb", "cbc") else data)
    actual_iv = None if mode == "ecb" else iv
    encryptor = CipherStream(mode, key, actual_iv)
    actual = b"".join(encryptor.update(data[i:i + chunk_size])
                      for i in range(0, len(data), chunk_size)) + encryptor.finalize()
    assert actual == expected
    decryptor = CipherStream(mode, key, actual_iv, decrypt=True)
    plaintext = b"".join(decryptor.update(actual[i:i + chunk_size])
                         for i in range(0, len(actual), chunk_size)) + decryptor.finalize()
    assert plaintext == data


def test_stream_counter_wrap_and_partial_chunks():
    key, iv = bytes(32), b"\xff" * 16
    cipher = CipherStream("ctr", key, iv)
    actual = cipher.update(bytes(17)) + cipher.update(bytes(16)) + cipher.finalize()
    reference = AES.new(key, AES.MODE_ECB)
    expected = (reference.encrypt(iv) + reference.encrypt(bytes(16))
                + reference.encrypt(bytes(15) + b"\x01")[:1])
    assert actual == expected


@pytest.mark.parametrize("mode", ["ecb", "cbc"])
@pytest.mark.parametrize("length", [0, 1, 15, 17, 31])
def test_stream_rejects_truncated_padded_ciphertext(mode, length):
    cipher = CipherStream(mode, bytes(16), None if mode == "ecb" else bytes(16), decrypt=True)
    cipher.update(bytes(length))
    with pytest.raises(ValueError, match="ciphertext length"):
        cipher.finalize()


def test_stream_lifecycle_and_parameters():
    with pytest.raises(ValueError, match="unsupported"):
        CipherStream("invalid", bytes(16))
    with pytest.raises(ValueError, match="IV"):
        CipherStream("ecb", bytes(16), bytes(16))
    with pytest.raises(ValueError):
        CipherStream("ctr", bytes(24), bytes(16))
    with pytest.raises(ValueError):
        CipherStream("cbc", bytes(16), bytes(15))
    with pytest.raises(ValueError):
        CipherStream("cbc", bytes(16))
    with pytest.raises(TypeError):
        CipherStream("ecb", bytes(16)).update("text")
    cipher = CipherStream("ecb", bytes(16))
    cipher.finalize()
    for action in (lambda: cipher.update(b"x"), cipher.finalize):
        with pytest.raises(ValueError, match="finalized"):
            action()


def test_transform_stream_reads_short_bounded_chunks():
    class ShortReads(io.BytesIO):
        def read(self, size=-1):
            assert 0 < size <= 8192
            return super().read(min(size, 13))

    data = bytes(range(256)) * 100 + b"last"
    output = io.BytesIO()
    transform_stream(ShortReads(data), output, "cbc", bytes(32), bytes(16))
    reference = AES.new(bytes(32), AES.MODE_CBC, iv=bytes(16))
    assert output.getvalue() == reference.encrypt(pad(data, 16))
