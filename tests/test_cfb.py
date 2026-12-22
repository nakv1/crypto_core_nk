import pytest

from cryptocore.modes.cfb import decrypt, encrypt


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
CIPHERTEXT = bytes.fromhex(
    "3b3fd92eb72dad20333449f8e83cfb4a"
    "c8a64537a0b3a93fcde3cdad9f1ce58b"
    "26751f67a3cbb140b1808cf187a4f4df"
    "c04b05357c5d1c0eeac4c66f9ff7f2e6"
)


def test_encrypt_matches_full_nist_sp_800_38a_f_3_13_vector():
    assert encrypt(KEY, IV, PLAINTEXT) == CIPHERTEXT


def test_decrypt_matches_full_nist_sp_800_38a_f_3_13_vector():
    assert decrypt(KEY, IV, CIPHERTEXT) == PLAINTEXT


@pytest.mark.parametrize("length", [1, 15, 17, 33, 50])
def test_partial_data_matches_nist_vector_prefix(length):
    plaintext = PLAINTEXT[:length]
    ciphertext = CIPHERTEXT[:length]

    assert encrypt(KEY, IV, plaintext) == ciphertext
    assert decrypt(KEY, IV, ciphertext) == plaintext


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32, 33])
def test_round_trip_preserves_length_at_block_boundaries(length):
    data = bytes(range(length))

    ciphertext = encrypt(KEY, IV, data)
    plaintext = decrypt(KEY, IV, ciphertext)

    assert len(ciphertext) == len(data)
    assert len(plaintext) == len(ciphertext)
    assert plaintext == data


@pytest.mark.parametrize(
    "data",
    [
        b"short text",
        b"exactly-16-bytes",
        bytes(range(64)),
        b"A" * 37,
        bytes([0x00, 0xFF, 0x10, 0x80]) * 23,
    ],
)
def test_encrypt_then_decrypt_returns_original_bytes(data):
    assert decrypt(KEY, IV, encrypt(KEY, IV, data)) == data


def test_cfb_functions_accept_empty_data():
    assert encrypt(KEY, IV, b"") == b""
    assert decrypt(KEY, IV, b"") == b""


@pytest.mark.parametrize("operation", [encrypt, decrypt])
@pytest.mark.parametrize("invalid_iv", [b"x" * 15, b"x" * 17])
def test_cfb_functions_reject_wrong_iv_length(operation, invalid_iv):
    with pytest.raises(ValueError, match="IV must be exactly 16 bytes"):
        operation(KEY, invalid_iv, b"")


def test_aes256_matches_full_nist_vector():
    """NIST SP 800-38A, F.3.17/F.3.18, четыре блока AES-256."""
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    plaintext = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    )
    ciphertext = bytes.fromhex(
        "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407b"
        "df10132415e54b92a13ed0a8267ae2f975a385741ab9cef82031623d55b1e471"
    )
    assert encrypt(key, IV, plaintext) == ciphertext
    assert decrypt(key, IV, ciphertext) == plaintext
