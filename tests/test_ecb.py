import pytest

from cryptocore.modes.ecb import (
    CiphertextLengthError,
    decrypt,
    decrypt_raw,
    encrypt,
    encrypt_raw,
)


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PLAINTEXT_BLOCK = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
CIPHERTEXT_BLOCK = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")


def test_encrypt_raw_matches_nist_sp_800_38a_f_1_1():
    assert encrypt_raw(KEY, PLAINTEXT_BLOCK) == CIPHERTEXT_BLOCK


def test_decrypt_raw_matches_nist_sp_800_38a_f_1_1():
    assert decrypt_raw(KEY, CIPHERTEXT_BLOCK) == PLAINTEXT_BLOCK


def test_raw_functions_do_not_change_length_or_apply_padding():
    plaintext = PLAINTEXT_BLOCK * 2

    ciphertext = encrypt_raw(KEY, plaintext)

    assert len(ciphertext) == len(plaintext)
    assert len(decrypt_raw(KEY, ciphertext)) == len(ciphertext)
    assert decrypt_raw(KEY, ciphertext) == plaintext


@pytest.mark.parametrize(
    "plaintext",
    [
        b"",
        b"short text",
        b"exactly-16-bytes",
        bytes(range(64)),
        b"\x00\xff\x00\xff" * 17,
    ],
)
def test_encrypt_then_decrypt_returns_original_bytes(plaintext):
    assert decrypt(KEY, encrypt(KEY, plaintext)) == plaintext


@pytest.mark.parametrize("ciphertext", [b"", b"x" * 15])
def test_decrypt_rejects_invalid_ciphertext_length(ciphertext):
    with pytest.raises(CiphertextLengthError):
        decrypt(KEY, ciphertext)


@pytest.mark.parametrize("operation", [encrypt_raw, decrypt_raw])
def test_raw_functions_require_complete_blocks(operation):
    with pytest.raises(ValueError):
        operation(KEY, b"incomplete")


def test_aes256_matches_full_nist_vector():
    """NIST SP 800-38A, F.1.5/F.1.6, четыре блока AES-256."""
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    )
    ciphertext = bytes.fromhex(
        "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"
        "b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7"
    )
    assert encrypt_raw(key, plaintext) == ciphertext
    assert decrypt_raw(key, ciphertext) == plaintext
