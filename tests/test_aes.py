import pytest

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from cryptocore.aes import AES128, AES256, AESBlockCipher, decrypt_block, encrypt_block
from cryptocore.modes import cbc, cfb, ctr, ecb, gcm, ofb


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
BLOCK = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")


@pytest.mark.parametrize("operation", [encrypt_block, decrypt_block])
@pytest.mark.parametrize("length", [0, 15, 17, 24, 31, 33])
def test_block_operation_rejects_wrong_key_length(operation, length):
    with pytest.raises(ValueError):
        operation(bytes(length), BLOCK)


@pytest.mark.parametrize("operation", [encrypt_block, decrypt_block])
def test_block_operation_rejects_wrong_block_length(operation):
    with pytest.raises(ValueError):
        operation(KEY, b"short block")


@pytest.mark.parametrize("key,cipher_type,expected", [
    (KEY, AES128, "3ad77bb40d7a3660a89ecaf32466ef97"),
    (bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
     AES256, "f3eed1bdb5d2a03c064b5a7e3db181f8"),
])
def test_nist_block_vectors(key, cipher_type, expected):
    ciphertext = bytes.fromhex(expected)
    assert encrypt_block(key, BLOCK) == ciphertext
    assert decrypt_block(key, ciphertext) == BLOCK
    for cipher in (cipher_type(key), AESBlockCipher(key)):
        assert cipher.encrypt_block(BLOCK) == ciphertext
        assert cipher.decrypt_block(ciphertext) == BLOCK
        assert cipher.encrypt_block(BLOCK) == ciphertext


@pytest.mark.parametrize("cipher_type,key_length,length", [
    (cipher_type, key_length, length)
    for cipher_type, key_length in [(AES128, 16), (AES256, 32)]
    for length in [0, 15, 16, 17, 24, 31, 32, 33] if length != key_length
])
def test_explicit_variant_rejects_other_key_sizes(cipher_type, key_length, length):
    with pytest.raises(ValueError, match=f"exactly {key_length} bytes"):
        cipher_type(bytes(length))


@pytest.mark.parametrize("cipher_type,length", [(AES128, 16), (AES256, 32)])
@pytest.mark.parametrize("operation", ["encrypt_block", "decrypt_block"])
@pytest.mark.parametrize("block_length", [0, 15, 17, 32])
def test_reusable_cipher_rejects_wrong_block_length(cipher_type, length, operation, block_length):
    with pytest.raises(ValueError, match="block must be exactly 16 bytes"):
        getattr(cipher_type(bytes(length)), operation)(bytes(block_length))


@pytest.mark.parametrize("key_length", [16, 32])
@pytest.mark.parametrize("mode", [ecb, cbc, cfb, ofb, ctr, gcm])
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32, 257])
def test_both_key_sizes_match_independent_modes(key_length, mode, length):
    key = bytes(range(key_length))
    data = (bytes(range(256)) * 2)[:length]
    name = mode.__name__.rsplit(".", 1)[1]
    iv = bytes(range(12 if mode is gcm else 16))
    options = {}
    if mode is cfb:
        options = {"iv": iv, "segment_size": 128}
    elif mode is ctr:
        options = {"nonce": b"", "initial_value": int.from_bytes(iv, "big")}
    elif mode is gcm:
        options = {"nonce": iv, "mac_len": 16}
    elif mode is not ecb:
        options = {"iv": iv}
    reference = AES.new(key, getattr(AES, "MODE_" + name.upper()), **options)
    if mode is gcm:
        ciphertext, tag = reference.encrypt_and_digest(data)
        expected = ciphertext + tag
    else:
        expected = reference.encrypt(pad(data, 16) if mode in (ecb, cbc) else data)
    parameters = (key,) if mode is ecb else (key, iv)
    assert mode.encrypt(*parameters, data) == expected
    assert mode.decrypt(*parameters, expected) == data


@pytest.mark.parametrize("mode", [ecb, cbc, cfb, ofb, ctr])
@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
@pytest.mark.parametrize("key_length", [0, 24, 31, 33])
def test_modes_reject_invalid_keys_even_for_empty_input(mode, operation, key_length):
    if mode in (ecb, cbc):
        operation += "_raw"
    parameters = (bytes(key_length),) if mode is ecb else (bytes(key_length), bytes(16))
    with pytest.raises(ValueError, match="key must be exactly 16 or 32 bytes"):
        getattr(mode, operation)(*parameters, b"")
