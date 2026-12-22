# Руководство пользователя CryptoCore

CryptoCore 0.1.0 — учебная библиотека и CLI для AES-128/256, SHA-256/SHA3-256,
HMAC-SHA256, AES-CMAC и PBKDF2-HMAC-SHA256. Для шифрования с проверкой
подлинности используйте GCM. [API](API.md) описывает библиотечные вызовы,
[DEVELOPMENT](DEVELOPMENT.md) — проверку и сборку.

## Установка

Нужен Python 3.10+ с pip. Windows PowerShell:

```powershell
git clone https://github.com/nakv1/crypto_core_nk.git
cd crypto_core_nk
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

Linux/macOS (bash/zsh):

```bash
git clone https://github.com/nakv1/crypto_core_nk.git
cd crypto_core_nk
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

Если активация PowerShell запрещена, запускайте
`.\.venv\Scripts\python.exe -m cryptocore` и pip тем же интерпретатором.
Установка `python -m pip install -e ".[dev,speed]"` добавляет тесты и
необязательное ускорение собственных SHA/PBKDF2 через Numba. Без Numba
алгоритмы работают на Python. Версии проверенной среды зафиксированы
в `requirements/windows-py313.lock`; применение описано в DEVELOPMENT.

Все команды `cryptocore ...` равнозначны `python -m cryptocore ...`.
Справка: `cryptocore --help`, `cryptocore dgst --help`,
`cryptocore derive --help`. Команды ниже записаны в одну строку и подходят
PowerShell и bash, кроме явно отмеченных сравнений файлов.

Пояснения в справке, предупреждения и результаты проверок CLI написаны
по-русски. Названия команд и флагов, hex-ключи, хеши и форматы файлов сохранены.
Дополнительные системные подробности ошибок могут зависеть от языка ОС.

В Git Bash на Windows после активации окружения включите UTF-8 для Python,
чтобы русский текст не выводился в системной кодировке Windows:

```bash
source .venv/Scripts/activate
export PYTHONUTF8=1
cryptocore --help
```

## Шпаргалка

| Задача | Команда |
|---|---|
| Зашифровать с новым ключом | `cryptocore --algorithm aes --mode gcm --encrypt --input message.bin` |
| Зашифровать с новым ключом AES-256 | `cryptocore --algorithm aes --mode gcm --key-size 256 --encrypt --input message.bin` |
| Зашифровать через Encrypt-then-MAC | `cryptocore --algorithm aes --mode etm --key-size 256 --encrypt --input message.bin` |
| Расшифровать | `cryptocore --algorithm aes --mode gcm --decrypt --key KEY_HEX --input message.bin.enc` |
| SHA-256 | `cryptocore dgst --algorithm sha256 --input message.bin` |
| SHA3-256 | `cryptocore dgst --algorithm sha3-256 --input message.bin` |
| Создать HMAC | `cryptocore dgst --hmac --key KEY_HEX --input message.bin --output message.hmac` |
| Проверить HMAC | `cryptocore dgst --hmac --key KEY_HEX --input message.bin --verify message.hmac` |
| Создать CMAC | `cryptocore dgst --cmac --key AES_KEY_HEX --input message.bin --output message.cmac` |
| Получить ключ | `cryptocore derive --password-file password.bin --iterations 600000 --length 32 --output master.key` |

`KEY_HEX`/`AES_KEY_HEX` здесь — места для своих ключей, а не буквальные значения.
AES и CMAC требуют 32 hex-символа (AES-128, 16 байт) или 64 (AES-256,
32 байта), HMAC — чётный hex
произвольной длины. Hex задаётся без пробелов и `0x`, регистр неважен.
Все ключи в воспроизводимых примерах ниже публичны и предназначены для тестов.

## Шифрование и расшифрование во всех режимах

Подготовьте `message.bin` с любым бинарным содержимым. Во всех режимах
поддерживаются AES-128 и AES-256; вариант определяется по длине ключа.
Примеры ниже используют AES-128. Для AES-256 передайте 64 hex-символа:

```text
cryptocore --algorithm aes --mode gcm --encrypt --key 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4 --input message.bin --output message.aes256.gcm
cryptocore --algorithm aes --mode gcm --decrypt --key 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4 --input message.aes256.gcm --output restored.aes256.bin
```

```text
cryptocore --algorithm aes --mode ecb --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.bin --output message.ecb
cryptocore --algorithm aes --mode ecb --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.ecb --output restored.ecb
cryptocore --algorithm aes --mode cbc --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.bin --output message.cbc
cryptocore --algorithm aes --mode cbc --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.cbc --output restored.cbc
cryptocore --algorithm aes --mode cfb --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.bin --output message.cfb
cryptocore --algorithm aes --mode cfb --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.cfb --output restored.cfb
cryptocore --algorithm aes --mode ofb --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.bin --output message.ofb
cryptocore --algorithm aes --mode ofb --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.ofb --output restored.ofb
cryptocore --algorithm aes --mode ctr --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.bin --output message.ctr
cryptocore --algorithm aes --mode ctr --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.ctr --output restored.ctr
cryptocore --algorithm aes --mode gcm --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.bin --output message.gcm
cryptocore --algorithm aes --mode gcm --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --input message.gcm --output restored.gcm
```

Сравнение точных байтов: `cmp message.bin restored.gcm` в bash; в PowerShell
`python -c "from pathlib import Path; assert Path('message.bin').read_bytes() == Path('restored.gcm').read_bytes()"`.

| Режим | Файл | Размер при plaintext N байт |
|---|---|---|
| ECB | ciphertext с PKCS#7 | `16 * (N // 16 + 1)` |
| CBC | IV[16] + ciphertext с PKCS#7 | `16 + 16 * (N // 16 + 1)` |
| CFB-128, OFB, CTR | IV[16] + ciphertext | `16 + N` |
| GCM | nonce[12] + ciphertext + tag[16] | `28 + N` |
| EtM | IV[16] + ciphertext + HMAC[32] | `48 + N` |

Формат не хранит имя алгоритма/режима, размер ключа, AAD, пароль или ключ. Эти параметры
передаются получателю отдельно. Все AES-режимы CLI обрабатывают файлы
частями по 8192 байта. GCM/EtM при расшифровании дополнительно сохраняют
проверяемый ciphertext во временном файле. Для атомарной публикации
любого результата нужен свободный диск рядом с выходным файлом.

При шифровании IV/nonce генерируется ОС; задавать `--iv`/`--nonce` запрещено.
Для внешнего **чистого ciphertext** CBC/CFB/OFB/CTR передайте 16-байтный IV:

```text
cryptocore --algorithm aes --mode ctr --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --iv 101112131415161718191a1b1c1d1e1f --input external.raw --output restored.bin
```

С явным `--iv` заголовок не пропускается. ECB IV не принимает.

Без `--output` добавляется `.enc` или `.dec` к полному имени входа; существующий
автоматический путь не заменяется. Явный `--output` разрешает перезапись.
Все команды публикуют результат атомарно; при ошибке прежний файл сохраняется.
Сначала готовится временный файл, затем выполняется замена или эксклюзивная
публикация. Это не гарантирует сохранность при отключении питания и fsync.
Без `--key` при шифровании ключ AES генерируется и один раз выводится в stdout.
По умолчанию генерируется ключ AES-128; для AES-256 укажите `--key-size 256`.
Флаг `--key-size 128` явно выбирает AES-128. При переданном `--key` флаг
необязателен; если указан, его значение должно совпасть с длиной ключа,
иначе команда завершается с кодом 2 до чтения файлов.
Сохраните его отдельно сразу: в пакете его нет. При расшифровании ключ обязателен.

## GCM и AAD

AAD проверяется, но не шифруется и не входит в файл. Например, ASCII `header`
передаётся hex-строкой `686561646572`:

```text
cryptocore --algorithm aes --mode gcm --encrypt --key 2b7e151628aed2a6abf7158809cf4f3c --aad 686561646572 --input message.bin --output with-aad.gcm
cryptocore --algorithm aes --mode gcm --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --aad 686561646572 --input with-aad.gcm --output restored.bin
```

Для бинарного AAD используйте `--aad-file metadata.bin` в обеих командах.
Он читается частями. `--aad` и `--aad-file` взаимоисключающие; отсутствие
обоих означает пустой AAD. `--aad` не принимает произвольный текст.

Внешний GCM-файл с форматом `ciphertext || tag[16]` расшифровывается с
`--nonce` (24 hex-символа) либо его псевдонимом `--iv`:

```text
cryptocore --algorithm aes --mode gcm --decrypt --key 2b7e151628aed2a6abf7158809cf4f3c --nonce 101112131415161718191a1b --input external-gcm.raw --output restored.bin
```

Неверный ключ, AAD, nonce или подмена ciphertext/тега возвращают общий отказ
аутентификации с кодом 1. Открытый текст не создаётся, прежний выходной файл
сохраняется. Удаление временного файла не является гарантией стирания с диска.

## Encrypt-then-MAC через CLI

Режим `etm` использует собственные AES-CTR и HMAC-SHA256. `--key` содержит
случайный мастер-ключ 16/32 байта (32/64 hex-символа), из которого существующая
функция иерархии ключей выводит отдельные AES- и MAC-ключи с разными метками
назначения. Это не пароль: для пароля сначала выполните `derive`.
AES-128/256 выбирается по длине мастер-ключа; `--key-size` работает так же,
как в остальных режимах. Без ключа при шифровании он генерируется и выводится
один раз. Для расшифрования передайте тот же мастер-ключ.

```text
cryptocore --algorithm aes --mode etm --encrypt --key 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4 --aad 686561646572 --input message.bin --output message.etm
cryptocore --algorithm aes --mode etm --decrypt --key 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4 --aad 686561646572 --input message.etm --output restored.bin
```

Формат — `IV[16] || ciphertext || HMAC[32]`. IV генерируется автоматически;
`--iv` и `--nonce` в EtM не принимаются. AAD можно передать через `--aad`
или `--aad-file`, он не записывается в пакет. MAC проверяется до создания
plaintext. При неверном ключе, AAD или подмене файла команда возвращает код 1,
сохраняя прежний результат. Формула вывода ключей и API файлов — в [API](API.md).

## Хеши и их проверка

```text
cryptocore dgst --algorithm sha256 --input message.bin --output message.sha256
cryptocore dgst --algorithm sha3-256 --input message.bin --output message.sha3
```

Без `--output` вывод — `HASH_HEX  INPUT_PATH` (два пробела, LF).
`--output` сохраняет ту же строку UTF-8 и перезаписывает файл.
Для SHA-256 его можно проверить `sha256sum --check message.sha256` в bash
при совпадающем рабочем каталоге. Для SHA3-256 сравните первый токен с
`openssl dgst -sha3-256 message.bin`; в PowerShell для SHA-256 также доступен
`Get-FileHash -Algorithm SHA256 message.bin` (регистр hex несущественен).
В самом CLI `--verify` существует только для MAC; обычные хеши сравниваются
с отдельно сохранённым доверенным эталоном.

`--input -` у `dgst` читает бинарный stdin; пример bash:
`printf 'abc' | cryptocore dgst --algorithm sha256 --input -`.
PowerShell может изменить кодировку/переводы строк текста в конвейере.
Обычный хеш обнаруживает изменение, но атакующий может пересчитать его.

## HMAC и CMAC

```text
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.bin --output message.hmac
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input message.bin --verify message.hmac
cryptocore dgst --algorithm aes --cmac --key 00112233445566778899aabbccddeeff --input message.bin --output message.cmac
cryptocore dgst --cmac --key 00112233445566778899aabbccddeeff --input message.bin --verify message.cmac
```

HMAC использует SHA256; для нового ключа рекомендуется 32 случайных байта.
CMAC использует AES-128 с ключом 16 байт или AES-256 с ключом 32 байта.
Размер определяется по `--key`. Ключ MAC автоматически не генерируется.
`--algorithm` можно опустить при `--hmac`/`--cmac`.
Вывод генерации — `MAC_HEX INPUT_PATH` (один пробел, LF).
Файл проверки должен содержать ровно одну непустую запись с полным hex-MAC
первым токеном, остальная часть строки игнорируется. Вход задаёт `--input`;
имя из записи не используется для поиска файла. `--verify` и `--output`
несовместимы. Успех — код 0 и `[OK]`, подмена/неверный MAC — код 1.
Любая сторона с общим ключом может создать MAC: это не цифровая подпись.

## Получение ключей из пароля

```text
cryptocore derive --password password --salt 73616c74 --iterations 1 --length 20
```

Это публичный тест: ответ
`120fb6cffcf8b32c43e7225256c4f837a86548c9  73616c74`.
Для своего пароля используйте ровно один источник:

- `--password TEXT`: UTF-8, может остаться в истории и аргументах процесса;
- `--password-file FILE`: точные байты, **включая** BOM, NUL и переводы строк;
- `--password-env NAME`: значение переменной окружения в UTF-8.

```text
cryptocore derive --password-file password.bin --iterations 600000 --length 32 --output master.key
cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 600000 --length 16 --output aes.key
```

Без `--salt` генерируется соль 16 байт; явная соль — строгий чётный hex.
Всегда выводится `KEY_HEX  SALT_HEX`, даже с `--output`. Сам выходной файл
содержит только бинарный ключ. Сохраните соль, число итераций и длину рядом с
зашифрованными данными; ключ храните отдельно. Для повторения укажите ту же
соль и точные байты пароля. `--algorithm pbkdf2` единственный и задан по умолчанию;
другие значения по умолчанию — 100000 итераций и 32 байта по учебному заданию.
Подбирайте стоимость на своей системе; примеры с 600000 требуют установленного
`speed` для удобной скорости. Короткие пароль и соль не становятся сильными
из-за большого числа итераций. Отдельные ключи по назначению получайте через
`derive_key` из API.

CLI шифрования принимает hex-ключ, бинарный `aes.key` можно преобразовать в
hex для передачи `--key`. Флаг чтения ключа из файла у шифрования отсутствует.
CLI обнуляет свою изменяемую копию пароля после KDF, но Python не гарантирует
очистку всех копий, окружения, argv и состояний алгоритма.

## Устранение неполадок

| Сообщение/ситуация | Действие |
|---|---|
| `cryptocore` не найден | Активируйте venv или используйте `python -m cryptocore` |
| Ошибка длины key/IV/nonce | AES: 32/64 hex, IV: 32 hex, GCM nonce: 24 hex, без `0x`/пробелов |
| `Проверка подлинности не пройдена` | Сверьте ключ, AAD и формат заголовка; восстановите исходный пакет из доверенной копии |
| `неверное дополнение PKCS#7` | Проверьте режим/ключ, IV и наличие заголовка; padding не подтверждает подлинность |
| `выходной файл уже существует` | Выберите новое имя через `--output` либо удалите только свой ненужный результат |
| `нет прав` / `каталог не существует` | Проверьте права, наличие каталога и свободное место, включая временный диск |
| Неверный MAC после переноса файла | Укажите правильный `--input`, ключ и ожидаемый MAC; имя внутри записи игнорируется |
| Пароль из файла даёт иной ключ | Проверьте BOM/переводы строк и кодировку; CLI использует точные байты |
| Медленное derive/хеширование | Установите `.[speed]`, учтите первый прогрев и загрузку компилятора |
| Ошибка публикации в режиме exclusive | Файловая система должна поддерживать hard link; используйте подходящий локальный каталог |

Коды: 0 — успех, 1 — операционная ошибка/отказ проверки, 2 — ошибка аргументов.
Часть сообщений идёт в stderr, результаты/сгенерированные ключи — в stdout.

## Практика безопасности и совместимость

Используйте новый случайный ключ, храните его отдельно от ciphertext и не
передавайте через общие журналы. Автоматически выведенный ключ и stdout KDF
считаются секретными. Не повторяйте nonce/IV с тем же ключом; случайная
генерация не заменяет управление сроком использования ключа. Для файлов с
проверкой подлинности выбирайте GCM; классические режимы оставлены для обучения
и совместимости. Учебную реализацию нельзя считать прошедшей независимый аудит.

OpenSSL `enc` работает с чистым ciphertext: для CBC/CFB/OFB/CTR отделяйте IV,
согласуйте PKCS#7 для ECB/CBC. `enc` не поддерживает GCM; тесты используют
OpenSSL EVP API. OpenSSL `dgst`/`kdf` служат независимым эталоном.
GPG использует собственный контейнер и управление ключами; файлы CryptoCore
не являются GPG-сообщениями. CryptoCore не поддерживает публичные ключи,
подписи, keyring или автоматический парольный контейнер.

## Демонстрация

`python docs/examples/demo.py` создаёт временные файлы, получает ключ из
публичного учебного пароля, проверяет GCM/HMAC и намеренно меняет файл.
Сценарий проверяет отказ и сохранность прежнего результата; код 0 означает,
что все ожидаемые исходы получены. [План показа](DEMO.md).
