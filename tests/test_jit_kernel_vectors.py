"""Известные ответы Python-тел JIT и их соответствие машинному коду."""

import hashlib
from importlib import import_module

import pytest


@pytest.fixture
def kernels():
    """Необязательные ядра: базовая установка сохраняет обычные тесты."""
    pytest.importorskip("numba")
    return tuple(import_module(name) for name in (
        "cryptocore.hash.accelerated_sha256", "cryptocore.hash.accelerated_sha3",
        "cryptocore.kdf.accelerated_pbkdf2"))


@pytest.mark.parametrize("algorithm", ["sha256", "sha3"])
def test_compiled_and_python_hash_kernels_match_known_answer(kernels, monkeypatch, algorithm):
    from cryptocore.hash import SHA256, SHA3_256
    sha256, sha3, _ = kernels
    if algorithm == "sha256":
        module, initial = sha256, SHA256()._state
        data = b"abc\x80" + bytes(52) + (24).to_bytes(8, "big")
        expected = hashlib.sha256(b"abc").digest()
        encode = lambda words: b"".join(int(word).to_bytes(4, "big") for word in words)
        kernel, rotate = "_compress", "_ror"
    else:
        module, initial = sha3, SHA3_256()._state
        data = b"abc\x06" + bytes(131) + b"\x80"
        expected = hashlib.sha3_256(b"abc").digest()
        encode = lambda words: b"".join(int(word).to_bytes(8, "little") for word in words[:4])
        kernel, rotate = "_absorb", "_rol"
    assert encode(module.process(initial, data)) == expected
    monkeypatch.setattr(module, kernel, getattr(module, kernel).py_func)
    monkeypatch.setattr(module, rotate, getattr(module, rotate).py_func)
    # uint32/uint64 намеренно работают по модулю; NumPy сообщает об overflow.
    with module.np.errstate(over="ignore"):
        assert encode(module.process(initial, data)) == expected
        assert module.process(initial, b"") == initial


@pytest.mark.parametrize("iterations", [1, 2, 7])
def test_compiled_and_python_pbkdf2_chain_match_reference(kernels, monkeypatch, iterations):
    from cryptocore.mac import HMAC
    sha256, _, pbkdf2 = kernels
    prf = HMAC(b"password")
    first = prf.digest_message(b"salt\x00\x00\x00\x01")
    arguments = (prf._inner_base._state, prf._outer_base._state, first, iterations)
    expected = hashlib.pbkdf2_hmac("sha256", b"password", b"salt", iterations)
    assert pbkdf2.process(*arguments) == expected
    patches = [(sha256, "_ror", getattr(sha256, "_ror")),
               (pbkdf2, "_compress", getattr(sha256, "_compress")),
               (pbkdf2, "_write_words", getattr(pbkdf2, "_write_words")),
               (pbkdf2, "_chain", getattr(pbkdf2, "_chain"))]
    for module, name, dispatcher in patches:
        monkeypatch.setattr(module, name, dispatcher.py_func)
    with pbkdf2.np.errstate(over="ignore"):
        assert pbkdf2.process(*arguments) == expected
