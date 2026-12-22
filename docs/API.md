# API CryptoCore 0.1.0

Python 3.10+. Установка: `python -m pip install -e .`, ускорение — `.[speed]`.
Публичные интерфейсы перечислены ниже по модулям. Имена с начальным `_` и
`accelerated_*` — детали реализации; их сигнатуры не гарантируются.
Импортированные стандартные и сторонние классы не являются API CryptoCore.
Размеры в этом документе указаны в **байтах**, если явно не сказано иное.

## Связи модулей

```mermaid
flowchart TD
    CLI[cli / __main__] --> Files[file_io / aead.files / aead.etm_files]
    CLI --> Modes[modes]
    CLI --> Hash[hash]
    CLI --> MAC[mac]
    CLI --> KDF[kdf]
    CLI --> RNG[csprng]
    Files --> Modes
    Modes --> AES[aes: PyCryptodome, один блок]
    Modes --> Padding[padding]
    Modes --> RNG
    MAC --> AES
    MAC --> Hash
    KDF --> MAC
    ETM[aead.etm] --> MAC
    ETM --> Modes
    ETM --> RNG
    Hash --> JIT[необязательные собственные ядра Numba]
    KDF --> JIT
```

`cryptocore`, `modes` — пространства имён; `hash`, `mac`, `kdf` также
реэкспортируют перечисленные ниже классы и функции. `__main__` запускает CLI.
Совместимость: AES-128 и AES-256, CFB только CFB-128, GCM с полным тегом 16 байт.
Пакеты CryptoCore не являются контейнерами OpenSSL `Salted__`, GPG или CMS.
Проект учебный: собственные раунды SHA, GHASH и Python-код не гарантируют
постоянное время. Изменения API и форматов отражаются в [CHANGELOG](../CHANGELOG.md).

## `cryptocore.aes`

```python
BLOCK_SIZE = 16
encrypt_block(key: bytes, block: bytes) -> bytes
decrypt_block(key: bytes, block: bytes) -> bytes
AES128(key: bytes)
AES256(key: bytes)
AESBlockCipher(key: bytes)
# методы AESBlockCipher, AES128 и AES256
AESBlockCipher.encrypt_block(block: bytes) -> bytes
AESBlockCipher.decrypt_block(block: bytes) -> bytes
```

Функции шифруют/расшифровывают ровно один блок AES-128 или AES-256.
`key` — 16 или 32 байта, `block` и результат — всегда 16 байт.
`AESBlockCipher` выбирает вариант по длине ключа, `AES128` требует ровно
16 байт, `AES256` — ровно 32. Все три класса повторно используют расписание
ключа и предоставляют методы шифрования и расшифрования. Неверная длина вызывает
`ValueError`, неподходящий тип — `TypeError` со стороны Python/PyCryptodome.
Это примитив для построения режимов, без IV, padding или аутентификации.

```python
from cryptocore.aes import AES128, AES256, decrypt_block
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # публичный тестовый ключ
block = b"0123456789abcdef"
assert decrypt_block(key, AES128(key).encrypt_block(block)) == block
key256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
assert AES256(key256).decrypt_block(AES256(key256).encrypt_block(block)) == block
```

## `cryptocore.padding`

```python
BLOCK_SIZE = 16
class PaddingError(ValueError): ...
pad(data: bytes) -> bytes
unpad(data: bytes) -> bytes
```

`pad` добавляет PKCS#7: от 1 до 16 байт, включая полный блок для кратного
входа. `unpad` проверяет и удаляет padding; пустой/некратный вход, неверная
длина или байты дополнения вызывают `PaddingError`. Тип входа — `bytes`.
Пример: `assert unpad(pad(b"abc")) == b"abc"`. Проверка padding не заменяет MAC.

## `cryptocore.modes.ecb`, `.cbc`, `.cfb`, `.ofb`, `.ctr`

```python
# ecb
encrypt(key: bytes, plaintext: bytes) -> bytes
decrypt(key: bytes, ciphertext: bytes) -> bytes
encrypt_raw(key: bytes, data: bytes) -> bytes
decrypt_raw(key: bytes, data: bytes) -> bytes
class CiphertextLengthError(ValueError): ...

# cbc
encrypt(key: bytes, iv: bytes, data: bytes) -> bytes
decrypt(key: bytes, iv: bytes, data: bytes) -> bytes
encrypt_raw(key: bytes, iv: bytes, data: bytes) -> bytes
decrypt_raw(key: bytes, iv: bytes, data: bytes) -> bytes
class CiphertextLengthError(ValueError): ...

# одинаковые сигнатуры в cfb, ofb, ctr
encrypt(key: bytes, iv: bytes, data: bytes) -> bytes
decrypt(key: bytes, iv: bytes, data: bytes) -> bytes
```

`key` — 16 или 32 байта, `iv` — 16 байт; библиотечный вызов не генерирует IV и не
включает его в результат. Результат — преобразованные `bytes`.
ECB/CBC `encrypt` добавляют PKCS#7, `decrypt` проверяют и удаляют его.
Их `raw`-варианты требуют кратную 16 длину, включая нулевую, и не меняют её.
CFB/OFB/CTR принимают любую длину, сохраняют её и не используют padding.
CTR трактует IV как начальный 128-битный big-endian счётчик с инкрементом
по модулю 2^128. Не допускайте повторного использования потока счётчиков.

Неверные размеры ключа/IV или некратный `raw`-вход вызывают `ValueError`.
ECB/CBC `decrypt` с пустым или некратным ciphertext вызывают свой
`CiphertextLengthError`, неверное дополнение — `PaddingError`.
Ключ проверяется также для пустых `raw` и потоковых входов.
Эти режимы не аутентифицируют данные; ECB раскрывает повторяющиеся блоки.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes import cbc, cfb, ctr, ecb, ofb
key = generate_random_bytes(16)
assert ecb.decrypt(key, ecb.encrypt(key, b"example")) == b"example"
for mode in (cbc, cfb, ofb, ctr):
    iv = generate_random_bytes(16)  # новый для каждой операции
    assert mode.decrypt(key, iv, mode.encrypt(key, iv, b"example")) == b"example"
```

## `cryptocore.modes.streaming`

```python
CipherStream(mode: str, key: bytes, iv: bytes | None = None, *, decrypt: bool = False)
CipherStream.update(data: bytes) -> bytes
CipherStream.finalize() -> bytes
transform_stream(source: BinaryIO, output: BinaryIO, mode: str, key: bytes,
                 iv: bytes | None = None, *, decrypt: bool = False) -> None
class InputReadError(OSError): ...
```

Режимы — `ecb`, `cbc`, `cfb`, `ofb`, `ctr`; ключ 16/32 байта. ECB требует
`iv=None`, остальные — IV 16 байт. `update` сохраняет цепочку или счётчик
между вызовами и удерживает не более 31 байта. PKCS#7 применяется/проверяется
один раз в `finalize`; декодирование ECB/CBC удерживает последний блок.
Методы после финализации вызывают `ValueError`. Неверные режим/ключ/IV,
длина ciphertext и padding вызывают те же ошибки, что обычные AES-режимы.
Небинарный `update` — `TypeError`. `transform_stream` читает порциями до
8192 байт, не добавляет IV в поток и не закрывает переданные потоки.
Ошибки чтения оборачиваются в `InputReadError`, записи — `OSError`.
Для публикации результата используйте `atomic_output`; обычные режимы
по-прежнему не аутентифицируют данные.

## `cryptocore.aead` и `cryptocore.modes.gcm`

Для аннотаций ниже `Binary = bytes | bytearray | memoryview`,
`AAD = Binary | Iterable[Binary]`. Итераторы AAD потребляются один раз;
повторной операции нужен новый итератор. Строки AAD не кодируются автоматически.

```python
class AuthenticationError(ValueError): ...
aad_chunks(aad: AAD) -> Iterator[bytes]

GCM(key: bytes, nonce: bytes | None = None)
GCM.encrypt(plaintext: bytes, aad: AAD = b"") -> bytes
GCM.decrypt(packet: bytes, aad: AAD = b"") -> bytes

encrypt(key: bytes, nonce: bytes, data: bytes, aad: AAD = b"") -> bytes
decrypt(key: bytes, nonce: bytes, data: bytes, aad: AAD = b"") -> bytes
```

`AuthenticationError` сообщает общий отказ проверки без определения
неверного поля. `aad_chunks` нормализует части в `bytes`, при небинарной
части вызывает `TypeError`.

`GCM` проверяет ключ длиной 16 или 32 байта при создании. Без `nonce` каждый `encrypt`
генерирует новый 12-байтный nonce; поле `nonce` содержит последнее значение
(до первого шифрования — `None`). Результат — `nonce || ciphertext || tag[16]`.
`decrypt` читает nonce из пакета. При явном nonce экземпляр использует его
длину и требует совпадения заголовка. **Не шифруйте повторно с одним nonce
и ключом**; явный nonce предназначен для тестовых векторов/совместимости.
Повторная попытка `encrypt` на одном экземпляре с явным nonce вызывает
`ValueError`, включая случай ошибки первой попытки. `decrypt` можно вызывать
повторно. Проверка не ведёт общий реестр nonce между экземплярами/процессами;
объекты предназначены для последовательного использования.

Функции `encrypt`/`decrypt` принимают nonce отдельно: результат/вход —
`ciphertext || tag[16]`. Непустой nonce может иметь длину, отличную от 12;
для таких значений J0 вычисляется через GHASH. Пустой/слишком длинный nonce
или неверный ключ — `ValueError`, небинарный nonce/AAD — `TypeError`.
Неверный тег, ключ, AAD, заголовок или короткий пакет — `AuthenticationError`.
Проверка тега предшествует созданию plaintext.

Лимиты: `MAX_DATA_BYTES = (2**32 - 2) * 16`,
`MAX_AAD_BYTES = (2**64 - 1) // 8`; превышение — `ValueError`.
Python/GHASH не гарантируют постоянное время. Случайные nonce не дают
математической гарантии уникальности: ограничивайте число сообщений на ключ.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.gcm import GCM
cipher = GCM(generate_random_bytes(16))
packet = cipher.encrypt(b"message", aad=b"metadata")
assert cipher.decrypt(packet, aad=b"metadata") == b"message"
```

### Низкоуровневые потоковые компоненты GCM

```python
multiply_gf(x: int, y: int) -> int
GHASH(h: bytes)
GHASH.update(data: Binary) -> None
GHASH.pad() -> None
GHASH.digest() -> bytes
GCTR(aes: AESBlockCipher, j0: bytes)
GCTR.update(data: bytes) -> bytes
GCMAuthenticator(key: bytes, nonce: bytes, aad: AAD = b"")
GCMAuthenticator.update(ciphertext: bytes) -> None
GCMAuthenticator.digest() -> bytes
GCMAuthenticator.verify(tag: bytes) -> None
```

`multiply_gf` умножает два целых 0..2^128−1 в представлении GHASH,
возвращает целое того же диапазона; вне диапазона — `ValueError`.
`GHASH` принимает 16-байтный H (иначе `ValueError`), `update` поглощает части,
`pad` завершает поле нулями до блока, `digest` возвращает 16 байт состояния.
При непустом неполном блоке `digest` вызывает `ValueError`: сначала `pad`.

`GCTR` требует AES-примитив и **готовый 16-байтный J0**; это не nonce.
`update` возвращает XOR с потоком inc32, продолжая неполный блок между
вызовами; лимит данных — как выше (`ValueError`).
`GCMAuthenticator` сразу поглощает AAD, предоставляет `aes` и `j0` для GCTR,
затем принимает ciphertext. `digest` финализирует и возвращает 16-байтный
тег; повторный вызов возвращает тот же тег, `update` после этого запрещён
(`ValueError`). `verify` финализирует и сравнивает полный тег через
`secrets.compare_digest`, при несовпадении — `AuthenticationError`.

```python
from cryptocore.modes.gcm import GCMAuthenticator, GCTR
key, nonce = bytes(16), bytes(12)  # только публичный тестовый пример
auth = GCMAuthenticator(key, nonce, b"header")
stream = GCTR(auth.aes, auth.j0)
ciphertext = stream.update(b"part 1") + stream.update(b"part 2")
auth.update(ciphertext)
tag = auth.digest()
auth.verify(tag)
```

## `cryptocore.aead.files`

```python
encrypt_file(key: bytes, input_path: str | Path, output_path: str | Path,
             aad: AAD = b"", *, exclusive: bool = False) -> None
decrypt_file(key: bytes, input_path: str | Path, output_path: str | Path,
             aad: AAD = b"", *, nonce: bytes | None = None,
             exclusive: bool = False) -> None
```

Потоковые GCM-файлы. Шифрование генерирует nonce 12 байт и пишет
`nonce || ciphertext || tag[16]`. По умолчанию расшифрование читает этот
формат; при явном `nonce` вход должен содержать только `ciphertext || tag`.
AAD не записывается: получатель предоставляет те же байты.

Ciphertext при расшифровании сохраняется во временный поток, проверяется,
затем расшифровывается именно эта копия. До успешной проверки нет plaintext
и выходного файла. Готовый результат публикуется атомарно, в том числе при
совпадении путей входа/выхода. `exclusive=True` запрещает замену существующего
файла даже при гонке; требует поддержки hard link файловой системой.
Ошибки: `OSError` (чтение, запись, временный диск, публикация),
`RandomGenerationError`, а также ошибки GCM выше. Прежний результат при
отказе проверки/записи сохраняется. Временные файлы удаляются при выходе;
это не гарантирует физического стирания с носителя.

```python
from cryptocore.aead.files import encrypt_file, decrypt_file
from cryptocore.csprng import generate_random_bytes
key = generate_random_bytes(16)
encrypt_file(key, "message.bin", "message.gcm", b"type=demo")
decrypt_file(key, "message.gcm", "restored.bin", b"type=demo")
```

## `cryptocore.aead.etm`

```python
EncryptThenMAC(key_material: Binary)
EncryptThenMAC.encrypt(plaintext: bytes, aad: AAD = b"") -> bytes
EncryptThenMAC.decrypt(packet: bytes, aad: AAD = b"") -> bytes
derive_key_material(master_key: bytes) -> bytes
```

Материал — 48 байт для AES-128-CTR или 64 для AES-256-CTR: первые 16/32
байта используются для AES, последние 32 — для HMAC-SHA256. Неверный тип/размер —
`TypeError`/`ValueError`. Каждый `encrypt` генерирует новый IV и возвращает
`IV[16] || ciphertext || HMAC[32]`. MAC аутентифицирует домен версии,
AES-ключ, IV, ciphertext, AAD и две 64-битные длины в байтах; точная формула
приведена в [README](../README.md#encrypt-then-mac).
`decrypt` проверяет MAC до CTR; короткий пакет или подмена —
`AuthenticationError`. AAD длиной >=2^64 — `ValueError`, ошибка CSPRNG —
`RandomGenerationError`. Методы класса работают с сообщением в памяти.
`derive_key_material` принимает мастер-ключ 16/32 байта и возвращает 48/64
байта для конструктора: `derive_key(master, "CryptoCore/EtM/encryption", len(master))`
и `derive_key(master, "CryptoCore/EtM/authentication", 32)`, соединённые в
этом порядке. Небинарный мастер — `TypeError`, неверная длина — `ValueError`.
CLI `--mode etm` использует именно этот вывод ключей. Пример разделения ключей:

```python
from cryptocore.aead.etm import EncryptThenMAC
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import derive_key
master = generate_random_bytes(32)
cipher = EncryptThenMAC(derive_key(master, "demo/encryption", 16)
                       + derive_key(master, "demo/authentication", 32))
packet = cipher.encrypt(b"message", b"header")
assert cipher.decrypt(packet, b"header") == b"message"
```

## `cryptocore.aead.etm_files`

```python
encrypt_file(key_material: bytes, input_path: str | Path, output_path: str | Path,
             aad: AAD = b"", *, exclusive: bool = False) -> None
decrypt_file(key_material: bytes, input_path: str | Path, output_path: str | Path,
             aad: AAD = b"", *, exclusive: bool = False) -> None
```

Используют тот же материал 48/64 байта и тот же пакет `IV[16] || C || HMAC[32]`,
что `EncryptThenMAC`. Файлы и AAD читаются частями. Проверяемый ciphertext
сохраняется во временный поток; plaintext создаётся только после проверки
полного MAC и вычисляется из сохранённой копии. Результат публикуется атомарно.
Ошибки аутентификации — `AuthenticationError`, ключей/AAD — как у EtM,
файловой системы — `OSError`. Нужен временный диск под ciphertext/результат.

## `cryptocore.hash` (`.sha256`, `.sha3_256`)

```python
SHA256()
SHA3_256()
# методы обоих классов
update(data: Binary) -> None
digest() -> bytes
hexdigest() -> str
```

Собственные SHA-256 (FIPS 180-4) и SHA3-256 (FIPS 202).
`digest_size = 32`, `block_size` — 64/136, `name` — `sha256`/`sha3-256`.
`update` принимает бинарную часть, включая неконтинуальный memoryview,
небинарный тип вызывает `TypeError`. `digest` возвращает 32 байта,
`hexdigest` — 64 строчных hex-символа. Оба не меняют состояние;
дальнейший `update` продолжает исходное сообщение. SHA-256 ограничен
64-битной длиной в битах; за пределами формата финализация вызывает
`OverflowError`. Хеш не подтверждает подлинность без секретного ключа.

```python
from cryptocore.hash import SHA256, SHA3_256
for algorithm in (SHA256, SHA3_256):
    state = algorithm()
    state.update(b"a")
    state.update(b"bc")
    print(state.hexdigest())
```

`cryptocore.hash.acceleration.get_processor(algorithm: str)` — служебный
селектор: для `sha256`/`sha3` возвращает функцию `(state, data) -> state`
или `None` при отсутствии Numba/`CRYPTOCORE_PURE_PYTHON=1`. Неизвестное имя
при включённом JIT может вызвать `ModuleNotFoundError`. Обычным пользователям
достаточно классов выше. Крупные части от 4096 байт обрабатываются собственными
скомпилированными раундами; ответы и потоковый контракт сохраняются.

## `cryptocore.mac` (`.hmac`, `.cmac`)

```python
HMAC(key: Binary, hash_function: str = "sha256")
CMAC(key: Binary)
# методы обоих классов
update(data: Binary) -> None
digest() -> bytes
hexdigest() -> str
compute(message: Binary) -> str
# дополнительно HMAC
digest_message(message: Binary) -> bytes
```

HMAC использует собственную SHA256, принимает ключ любой длины (включая
пустой для тестов), `hash_function` допускает только `sha256` (`ValueError`).
AES-CMAC требует ровно 16 или 32 байта (`ValueError`). Небинарный ключ/сообщение —
`TypeError`. HMAC: `block_size=64`, `digest_size=32`, `name="hmac-sha256"`;
CMAC: `block_size=16`, `digest_size=16`, `name="aes-128-cmac"` или
`"aes-256-cmac"` согласно длине ключа экземпляра.

`update` добавляет часть сообщения; `digest` и `hexdigest` возвращают полный
MAC без изменения состояния. `compute` вычисляет отдельное сообщение с тем
же ключом и возвращает hex, не добавляя его в рабочий поток.
`digest_message` — аналог `compute` HMAC с результатом `bytes`.
Для сравнения используйте `secrets.compare_digest`, не усекать теги.
MAC не шифрует данные и не является цифровой подписью.

```python
from secrets import compare_digest
from cryptocore.csprng import generate_random_bytes
from cryptocore.mac import HMAC, CMAC
for mac in (HMAC(generate_random_bytes(32)), CMAC(generate_random_bytes(16))):
    expected = bytes.fromhex(mac.compute(b"message"))
    mac.update(b"message")
    assert compare_digest(mac.digest(), expected)
```

### `cryptocore.mac.verification`

```python
MAX_RECORD_SIZE = 65536
read_expected_mac(path: str | Path, digest_size: int) -> bytes
```

Читает UTF-8 (допускается BOM), ровно одну непустую строку: первым токеном
должен быть полный hex-MAC длиной `digest_size * 2`, остаток имени игнорируется.
Для HMAC `digest_size=32`, CMAC — 16. Возвращает бинарный тег.
Пустые строки/внешние пробелы допустимы; несколько записей, неверный hex/длина
или более 65536 символов — `ValueError`; декодирование — `UnicodeError`,
файловые ошибки — `OSError`. Имя внутри записи **не выбирает входной файл**.
Пример: `expected = read_expected_mac("message.hmac", 32)`.

## `cryptocore.kdf` (`.pbkdf2`, `.hkdf`)

```python
pbkdf2_hmac_sha256(password: str | Binary, salt: Binary,
                   iterations: int, dklen: int = 32) -> bytes
derive_key(master_key: Binary, context: str, length: int = 32) -> bytes
```

PBKDF2 использует собственный HMAC-SHA256 по RFC 8018 §5.2. Пароль-строка
кодируется UTF-8 без нормализации; бинарные пароль и соль используются точно.
`iterations` — положительный `int` (не bool). `dklen`/`length` —
1..`(2**32-1)*32` байт, результат ровно такой длины. Пустые пароль/соль/мастер
допустимы математически; для новых операций используйте случайную соль >=16
байт и сильный пароль/случайный мастер. Неподходящие типы, bool — `TypeError`,
неположительные числа/превышение длины — `ValueError`, нехватка памяти —
`MemoryError`. Очень большие параметры требуют соответствующих ресурсов.

`derive_key` вычисляет блоки `HMAC(master_key, UTF8(context) || INT32_BE(i))`
для i с 1. Это счётчиковая схема задания, **не RFC 5869 HKDF**. Разные
контексты отделяют назначения, одинаковый контекст даёт префиксные ключи.
`context` должен быть `str` (`TypeError`); ошибки кодировки — `UnicodeError`.
Пароль и ключи не стираются гарантированно из памяти Python.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import pbkdf2_hmac_sha256, derive_key
salt = generate_random_bytes(16)  # сохранить вместе с числом итераций
master = pbkdf2_hmac_sha256("example password", salt, 600000, 32)
aes_key = derive_key(master, "application/encryption", 16)
mac_key = derive_key(master, "application/authentication", 32)
```

## `cryptocore.csprng`

```python
class RandomGenerationError(RuntimeError): ...
generate_random_bytes(num_bytes: int) -> bytes
```

Возвращает ровно `num_bytes` байт из `os.urandom`; 0 допустим.
Не-int/bool — `TypeError`, отрицательное значение — `ValueError`, отказ ОС —
`RandomGenerationError` с исходной причиной. Чрезмерный размер может вызвать
`OverflowError` или `MemoryError` из Python/ОС. Пример:
`key = generate_random_bytes(16)`. Модуль `random` для ключей не используется.

## `cryptocore.file_io`

```python
iter_chunks(stream: BinaryIO, chunk_size: int = 8192) -> Iterator[bytes]
read_file(path: str | Path) -> bytes
read_exact(stream: BinaryIO, size: int) -> bytes
write_file(path: str | Path, data: bytes) -> None
write_file_exclusive(path: str | Path, data: bytes) -> None
atomic_output(path: str | Path, exclusive: bool = False) -> ContextManager[BinaryIO]
```

`iter_chunks` читает бинарный поток до `b""`, продолжая после коротких чтений;
неположительный размер — `ValueError`. `read_file` читает файл целиком.
`read_exact` читает до заданного числа байт, продолжая короткие чтения до EOF;
отрицательный размер — `ValueError`. `write_file` и `write_file_exclusive`
публикуют результат атомарно через `atomic_output`; при ошибке прежний файл
сохраняется. Exclusive допускает только новый путь (`FileExistsError` при конфликте).

`atomic_output` выдаёт временный бинарный поток рядом с результатом; успешный
выход закрывает и публикует готовый файл через `os.replace` либо hard link
для `exclusive=True`. При ошибке до публикации прежний файл сохраняется,
временный удаляется по возможности. Ошибка очистки после успешной публикации
не отменяет уже опубликованный результат. Это атомарность видимости, без гарантии fsync/сохранности при
отключении питания. Все операции могут вызвать `OSError`, не создают
родительские каталоги. Защита каталогов/прав доступа остаётся у вызывающего.

```python
from cryptocore.file_io import atomic_output, iter_chunks
with open("message.bin", "rb") as source:
    with atomic_output("copy.bin", exclusive=True) as output:
        for chunk in iter_chunks(source):
            output.write(chunk)
```

## `cryptocore.cli`

```python
main(argv: Sequence[str] | None = None) -> int
build_encryption_parser() -> argparse.ArgumentParser
build_digest_parser() -> argparse.ArgumentParser
build_derive_parser() -> argparse.ArgumentParser
parse_key(value: str) -> bytes
parse_iv(value: str) -> bytes
parse_nonce(value: str) -> bytes
parse_mac_key(value: str) -> bytes
parse_aad(value: str) -> bytes
is_predictable_key(key: bytes) -> bool
```

`main` запускает шифрование, `dgst` или `derive`, возвращает 0/1 для
успеха/операционной ошибки. Неверные аргументы/`--help` вызывают
`SystemExit(2)`/`SystemExit(0)` через argparse; при `argv=None` берёт
`sys.argv[1:]`. Парсеры возвращают настроенный `ArgumentParser`.
Весь CLI описан в [USERGUIDE](USERGUIDE.md).

Справка и диагностика CLI локализованы на русский язык. Названия флагов,
коды завершения и форматы машинных данных (ключ, соль, хеш, MAC) сохранены.
Исключения криптографических модулей сохраняют свои прежние сообщения.

`parse_key` требует ровно 32 или 64 hex-символа; `parse_iv` — 32,
`parse_nonce` — 24. CLI `--key-size {128,256}` задаёт размер генерируемого
ключа или проверяет соответствие переданного `--key`. Без флага размер
определяется по ключу, а при генерации используется AES-128.
`parse_mac_key` и `parse_aad` — чётный hex произвольной длины, включая пустой.
Возвращают `bytes`, неверное значение — `argparse.ArgumentTypeError`.
`is_predictable_key` обнаруживает одинаковые/последовательные байты,
возвращает bool; это эвристика для ключа AES, не измерение энтропии.
Пример: `assert main(["dgst", "--algorithm", "sha256", "--input", "README.md"]) == 0`.
