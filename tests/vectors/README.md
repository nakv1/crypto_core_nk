# Источники тестовых векторов

Известные ответы находятся рядом с тестами соответствующего модуля. Они
проверяются обычной командой `python -m pytest -q`; отдельная загрузка не нужна.

| Алгоритм | Авторитетный источник | Файлы |
|---|---|---|
| AES-128, ECB/CBC/CFB-128/OFB/CTR | NIST FIPS 197; SP 800-38A, приложение F | `test_aes.py`, `test_ecb.py`, `test_cbc.py`, `test_cfb.py`, `test_ofb.py`, `test_ctr.py` |
| GCM, GHASH | NIST SP 800-38D и опубликованные GCM test cases | `test_gcm.py` |
| SHA-256 | NIST FIPS 180-4, CAVP/известные ответы | `test_sha256.py` |
| SHA3-256 | NIST FIPS 202, известные ответы | `test_sha3_256.py` |
| HMAC-SHA256 | RFC 4231 | `test_hmac.py` |
| AES-CMAC | NIST SP 800-38B / RFC 4493 | `test_cmac.py` |
| PBKDF2-HMAC-SHA256 | RFC 7914 §11 | `test_pbkdf2.py` |

RFC 6070 содержит PBKDF2-HMAC-**SHA1**. Его ответы нельзя использовать для
SHA256; объяснение и дополнительные эталоны находятся в TESTING, спринт 7.
Иерархия из `kdf/hkdf.py` — точная счётчиковая формула задания, не RFC 5869.
Для неё `test_key_hierarchy.py` проверяет формулу независимым стандартным HMAC.

Дополнительно: PyCryptodome проверяет режимы/CMAC/GCM, `hashlib` — SHA/KDF,
OpenSSL CLI — классические AES-режимы/MAC/KDF, OpenSSL EVP — GCM,
системный `sha256sum` — файл SHA-256. Эталоны используются только в тестах и
бенчмарках, а не как рабочая реализация SHA/MAC/KDF.
