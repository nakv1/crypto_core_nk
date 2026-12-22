# Команды и план защиты CryptoCore

## Что лучше показать

Рекомендуемый вариант — **автоматический показ с паузами по Enter**:
`python docs/examples/defense.py --pause`. Сценарий показывает реальные команды,
запускает CLI, сравнивает файлы и останавливается перед каждым спринтом.
Ты объясняешь результат и нажимаешь Enter для следующего шага.

Перепечатывать длинные команды на память не требуется. Для ручного показа
можно вставлять команды из этого файла. Полезно самостоятельно выполнить
2–3 операции: шифрование GCM, восстановление файла и отказ при неверном AAD.
Если преподаватель просит показать конкретный спринт, используй ручной раздел.

Порядок защиты:

1. Открыть README и кратко представить утилиту и библиотеку.
2. Запустить показ с паузами, комментируя восемь спринтов.
3. Показать реальный отказ HMAC и GCM/EtM при изменении данных.
4. Показать результат тестов, API.md и USERGUIDE.md.
5. При необходимости выполнить отдельную команду вручную.

Все ключи и пароли ниже учебные, публичные. Строки `[OK]` в сценарии выводятся
после реальной проверки: при неправильном результате сценарий завершается
с ошибкой. `hashlib` в сценарии служит независимым эталоном SHA/PBKDF2;
сама утилита вычисляет их собственными реализациями.

## Автоматический показ — Git Bash

Открой Git Bash. Выполни подготовку один раз в этом окне:

```bash
cd /c/Users/nak/PycharmProjects/crypto_core_nk
source .venv/Scripts/activate
export PYTHONUTF8=1
```

Рекомендуемый запуск для защиты — Enter перед каждым спринтом:

```bash
python docs/examples/defense.py --pause
```

Полностью автоматический запуск всех восьми спринтов:

```bash
python docs/examples/defense.py
```

Показ с полным набором тестов и покрытием в последнем спринте:

```bash
python docs/examples/defense.py --pause --full-tests
```

Это альтернативные варианты: запускать все три подряд не требуется.
Сценарий использует временную папку и удаляет её после завершения.
В обычном запуске спринт 8 выполняет выбранные тесты AES/CSPRNG/OpenSSL,
а с `--full-tests` — весь набор с покрытием. Ресурсные тесты включаются отдельно.
Длительность зависит от окружения и первого прогрева Numba.

## Автоматический показ — PowerShell

Открой Windows PowerShell. Подготовка:

```powershell
$projectRoot = 'C:\Users\nak\PycharmProjects\crypto_core_nk'
Set-Location -LiteralPath $projectRoot
$env:Path = "$projectRoot\.venv\Scripts;$env:Path"
$env:PYTHONUTF8 = '1'
```

Здесь Python и `cryptocore` берутся из `.venv` через PATH. Запускать
Activate.ps1 и менять политику исполнения PowerShell не требуется.

Рекомендуемый запуск для защиты:

```powershell
python docs/examples/defense.py --pause
```

Полностью автоматический запуск:

```powershell
python docs/examples/defense.py
```

С полным набором тестов:

```powershell
python docs/examples/defense.py --pause --full-tests
```

Короткая прежняя демонстрация также остаётся доступной в обеих оболочках:

```text
python docs/examples/demo.py
```

Она показывает KDF, GCM, EtM и HMAC; для показа по всем восьми спринтам
используй новый `defense.py`.

## Ручной показ — Git Bash

Все следующие блоки выполняй по порядку в одном окне. Можно вводить по одной
команде или вставить блок целиком. Не копируй приглашения терминала `$`.
Подготовка каждый раз создаёт новую временную папку.

### Подготовка

```bash
cd /c/Users/nak/PycharmProjects/crypto_core_nk
source .venv/Scripts/activate
export PYTHONUTF8=1
project_dir="$PWD"
demo_dir=$(mktemp -d)
cd "$demo_dir"
printf 'CryptoCore defense demonstration\n' > message.txt
key128="2b7e151628aed2a6abf7158809cf4f3c"
key256="603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
mac_key="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
```

### Спринт 1. CLI, ECB и восстановление файла

```bash
cryptocore --help
cat message.txt
cryptocore --algorithm aes --mode ecb --encrypt --key "$key128" --input message.txt --output ecb.enc
python -c "from pathlib import Path; print('Шифротекст в hex:', Path('ecb.enc').read_bytes().hex())"
cryptocore --algorithm aes --mode ecb --decrypt --key "$key128" --input ecb.enc --output ecb.dec
cat ecb.dec
cmp message.txt ecb.dec
echo "Код сравнения: $?"
```

Ожидается исходный текст после расшифрования и код сравнения `0`.
`cmp` сравнивает байты файлов. Код `1` означает различие, код `2` — ошибку
сравнения. Смотреть `$?` нужно сразу после `cmp`.

Конструкция `cmp message.txt ecb.dec && echo "Файлы совпадают"` тоже корректна:
`&&` запускает сообщение только при коде `0`. Отдельный `echo` просто печатает
текст и ничего не проверяет. Здесь для наглядности показан числовой результат.

Сказать: «AES-блок предоставляет PyCryptodome; режим ECB и PKCS#7 реализованы
в проекте. Сравнение подтверждает восстановление исходных байтов. Известные
ответы и совместимость проверяются отдельными тестами».

### Спринт 2. CBC, CFB, OFB, CTR и IV

```bash
for mode in cbc cfb ofb ctr; do
  cryptocore --algorithm aes --mode "$mode" --encrypt --key "$key128" --input message.txt --output "$mode.enc"
  cryptocore --algorithm aes --mode "$mode" --decrypt --key "$key128" --input "$mode.enc" --output "$mode.dec"
  cmp message.txt "$mode.dec" || break
done
python -c "from pathlib import Path; print('IV CBC:', Path('cbc.enc').read_bytes()[:16].hex())"
```

При совпадении `cmp` ничего не печатает. При различии сообщает о нём,
и цикл останавливается. IV занимает первые 16 байт файла; он не является секретом.

### Спринт 3. Случайные ключи двух размеров

```bash
cryptocore --algorithm aes --mode ctr --encrypt --input message.txt --output random128.enc
cryptocore --algorithm aes --mode ctr --key-size 256 --encrypt --input message.txt --output random256.enc
```

Появятся два сгенерированных ключа: 32 и 64 hex-символа. Сказать:
«Без --key генерируется случайный ключ; по умолчанию 128 бит, с флагом — 256.
Ключи и IV получают случайные байты ОС через os.urandom».

Если просят восстановить файл со сгенерированным ключом, вставь последний
выведенный ключ AES-256 в ответ на приглашение:

```bash
read -r -p 'Вставьте сгенерированный ключ AES-256: ' generated_key
cryptocore --algorithm aes --mode ctr --decrypt --key "$generated_key" --input random256.enc --output random256.dec
cmp message.txt random256.dec
echo "Код сравнения: $?"
```

### Спринт 4. SHA-256 и SHA3-256

```bash
cryptocore dgst --help
cryptocore dgst --algorithm sha256 --input message.txt
sha256sum message.txt
cryptocore dgst --algorithm sha3-256 --input message.txt
```

Первые два дайджеста должны совпасть. Обе хеш-функции в проекте собственные.

### Спринт 5. HMAC, CMAC и изменение одного бита

```bash
cryptocore dgst --hmac --key "$mac_key" --input message.txt --output message.hmac
cryptocore dgst --hmac --key "$mac_key" --input message.txt --verify message.hmac
python -c "from pathlib import Path; b=bytearray(Path('message.txt').read_bytes()); b[0]^=1; Path('changed.txt').write_bytes(b)"
cryptocore dgst --hmac --key "$mac_key" --input changed.txt --verify message.hmac
echo "Код отказа HMAC: $?"
cryptocore dgst --cmac --key "$key128" --input message.txt --output message.cmac
cryptocore dgst --cmac --key "$key128" --input message.txt --verify message.cmac
```

Оригинал проходит проверку, изменённый файл — нет; код отказа HMAC `1` ожидаем.
CMAC — реализованный бонус. Сказать: «Хеш вычисляется без секретного ключа,
MAC проверяет подлинность с общим секретным ключом».

### Спринт 6. GCM, AAD и Encrypt-then-MAC

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key "$key256" --aad 686561646572 --input message.txt --output message.gcm
cryptocore --algorithm aes --mode gcm --decrypt --key "$key256" --aad 686561646572 --input message.gcm --output gcm.dec
cmp message.txt gcm.dec
echo "Код сравнения GCM: $?"
cryptocore --algorithm aes --mode gcm --decrypt --key "$key256" --aad 00 --input message.gcm --output rejected.txt
echo "Код отказа GCM: $?"
if [ -e rejected.txt ]; then echo 'ОШИБКА: выходной файл существует'; else echo 'Открытый текст не создан'; fi
```

Ожидается успешное восстановление с правильным AAD и отказ с кодом `1`
при неверном AAD. Файл rejected.txt должен отсутствовать.

Теперь изменение одного бита тега и проверка сохранности прежнего результата:

```bash
python -c "from pathlib import Path; b=bytearray(Path('message.gcm').read_bytes()); b[-1]^=1; Path('changed.gcm').write_bytes(b)"
cryptocore --algorithm aes --mode gcm --decrypt --key "$key256" --aad 686561646572 --input changed.gcm --output gcm.dec
echo "Код отказа при изменении тега: $?"
cmp message.txt gcm.dec
echo "Прежний результат сохранён, если код сравнения равен 0: $?"
```

EtM — AES-CTR + HMAC-SHA256 с отдельными производными ключами:

```bash
cryptocore --algorithm aes --mode etm --encrypt --key "$key256" --aad 686561646572 --input message.txt --output message.etm
cryptocore --algorithm aes --mode etm --decrypt --key "$key256" --aad 686561646572 --input message.etm --output etm.dec
cmp message.txt etm.dec
echo "Код сравнения EtM: $?"
```

Сказать: «AAD проверяется, но не шифруется. GCM и EtM проверяют тег до
расшифрования. При отказе новый открытый текст не создаётся, прежний файл
сохраняется. Nonce GCM нельзя повторять с тем же ключом».

### Спринт 7. PBKDF2 и ключи назначения

```bash
cryptocore derive --help
cryptocore derive --password 'Demo-password-123' --salt 000102030405060708090a0b0c0d0e0f --iterations 100000 --length 32 --output master.key
python -c "from pathlib import Path; print('Длина ключа:', len(Path('master.key').read_bytes()))"
python -c "from pathlib import Path; from cryptocore.kdf import derive_key; m=Path('master.key').read_bytes(); print('Разные ключи назначения:', derive_key(m,'encryption',32) != derive_key(m,'authentication',32))"
```

Ожидается длина `32` и результат `True`. Объяснить пароль, соль, число
итераций и разные контексты получения ключей. Стоимость 100000 здесь взята
из учебного задания; это не универсальный выбор для любых реальных паролей.

### Спринт 8. Тесты и документация

```bash
cd "$project_dir"
python -m pytest -q tests/test_aes.py tests/test_csprng.py tests/test_openssl_compatibility.py tests/test_gcm_openssl.py tests/test_kdf_openssl.py
```

Открыть в PyCharm README.md, docs/API.md, docs/USERGUIDE.md и TESTING.md.
Тест CSPRNG включает проверку 1000 ключей без дубликатов; статистические
результаты NIST STS находятся в TESTING.md. Это не доказательство стойкости.
Для полного прогона и ресурсных проверок см. последний раздел этого файла.

## Ручной показ — PowerShell

Все следующие блоки выполняй по порядку в одном окне Windows PowerShell.
Синтаксис Bash (`source`, `export`, `cmp`, `$?`) сюда переносить не нужно.
Для проверки кода внешней программы здесь используется `$LASTEXITCODE`.

### Подготовка

```powershell
$projectRoot = 'C:\Users\nak\PycharmProjects\crypto_core_nk'
Set-Location -LiteralPath $projectRoot
$env:Path = "$projectRoot\.venv\Scripts;$env:Path"
$env:PYTHONUTF8 = '1'
$demoDir = Join-Path $env:TEMP ('cryptocore-defense-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $demoDir | Out-Null
Set-Location -LiteralPath $demoDir
Set-Content -LiteralPath message.txt -Value 'CryptoCore defense demonstration' -Encoding ascii
$key128 = '2b7e151628aed2a6abf7158809cf4f3c'
$key256 = '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4'
$macKey = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
```

### Спринт 1. CLI, ECB и восстановление файла

```powershell
cryptocore --help
Get-Content -LiteralPath message.txt
cryptocore --algorithm aes --mode ecb --encrypt --key $key128 --input message.txt --output ecb.enc
python -c "from pathlib import Path; print('Шифротекст в hex:', Path('ecb.enc').read_bytes().hex())"
cryptocore --algorithm aes --mode ecb --decrypt --key $key128 --input ecb.enc --output ecb.dec
Get-Content -LiteralPath ecb.dec
cmd.exe /c fc /b message.txt ecb.dec
Write-Host "Код сравнения: $LASTEXITCODE"
```

`fc /b` сравнивает файлы побайтово. При совпадении код `0`; при различии `1`,
при ошибке `2`. Вызов через cmd.exe нужен, потому что `fc` в PowerShell
может быть псевдонимом другой команды. Это реальная проверка средствами ОС.

### Спринт 2. CBC, CFB, OFB, CTR и IV

```powershell
foreach ($mode in @('cbc', 'cfb', 'ofb', 'ctr')) {
    cryptocore --algorithm aes --mode $mode --encrypt --key $key128 --input message.txt --output "$mode.enc"
    cryptocore --algorithm aes --mode $mode --decrypt --key $key128 --input "$mode.enc" --output "$mode.dec"
    cmd.exe /c fc /b message.txt "$mode.dec"
    if ($LASTEXITCODE -ne 0) { throw "Файлы для $mode не совпадают или недоступны" }
}
python -c "from pathlib import Path; print('IV CBC:', Path('cbc.enc').read_bytes()[:16].hex())"
```

Ожидается совпадение всех четырёх восстановленных файлов. IV хранится
в первых 16 байтах зашифрованного файла.

### Спринт 3. Случайные ключи двух размеров

```powershell
cryptocore --algorithm aes --mode ctr --encrypt --input message.txt --output random128.enc
cryptocore --algorithm aes --mode ctr --key-size 256 --encrypt --input message.txt --output random256.enc
```

Ожидается вывод ключей длиной 32 и 64 hex-символа. Если нужно показать
восстановление с автоматически сгенерированным ключом:

```powershell
$generatedKey = Read-Host 'Вставьте сгенерированный ключ AES-256'
cryptocore --algorithm aes --mode ctr --decrypt --key $generatedKey --input random256.enc --output random256.dec
cmd.exe /c fc /b message.txt random256.dec
Write-Host "Код сравнения: $LASTEXITCODE"
```

### Спринт 4. SHA-256 и SHA3-256

```powershell
cryptocore dgst --help
cryptocore dgst --algorithm sha256 --input message.txt
(Get-FileHash -LiteralPath message.txt -Algorithm SHA256).Hash
cryptocore dgst --algorithm sha3-256 --input message.txt
```

SHA-256 должен совпасть с Get-FileHash; регистр hex-букв значения не имеет.
PowerShell создаёт текст с собственным переводом строк, поэтому сравнивай
хеши одного и того же файла, созданного именно в этом показе.

### Спринт 5. HMAC, CMAC и изменение одного бита

```powershell
cryptocore dgst --hmac --key $macKey --input message.txt --output message.hmac
cryptocore dgst --hmac --key $macKey --input message.txt --verify message.hmac
python -c "from pathlib import Path; b=bytearray(Path('message.txt').read_bytes()); b[0]^=1; Path('changed.txt').write_bytes(b)"
cryptocore dgst --hmac --key $macKey --input changed.txt --verify message.hmac
Write-Host "Код отказа HMAC: $LASTEXITCODE"
cryptocore dgst --cmac --key $key128 --input message.txt --output message.cmac
cryptocore dgst --cmac --key $key128 --input message.txt --verify message.cmac
```

Первая проверка HMAC и проверка CMAC успешны. Отказ HMAC для changed.txt
с кодом `1` — ожидаемый результат.

### Спринт 6. GCM, AAD и Encrypt-then-MAC

```powershell
cryptocore --algorithm aes --mode gcm --encrypt --key $key256 --aad 686561646572 --input message.txt --output message.gcm
cryptocore --algorithm aes --mode gcm --decrypt --key $key256 --aad 686561646572 --input message.gcm --output gcm.dec
cmd.exe /c fc /b message.txt gcm.dec
Write-Host "Код сравнения GCM: $LASTEXITCODE"
cryptocore --algorithm aes --mode gcm --decrypt --key $key256 --aad 00 --input message.gcm --output rejected.txt
Write-Host "Код отказа GCM: $LASTEXITCODE"
Test-Path -LiteralPath rejected.txt
```

С правильным AAD файл восстанавливается. При неверном AAD ожидается код `1`,
а Test-Path должен вернуть `False`.

Изменение тега и сохранность существующего результата:

```powershell
python -c "from pathlib import Path; b=bytearray(Path('message.gcm').read_bytes()); b[-1]^=1; Path('changed.gcm').write_bytes(b)"
cryptocore --algorithm aes --mode gcm --decrypt --key $key256 --aad 686561646572 --input changed.gcm --output gcm.dec
Write-Host "Код отказа при изменении тега: $LASTEXITCODE"
cmd.exe /c fc /b message.txt gcm.dec
Write-Host "Прежний результат сохранён, если код сравнения равен 0: $LASTEXITCODE"
```

EtM:

```powershell
cryptocore --algorithm aes --mode etm --encrypt --key $key256 --aad 686561646572 --input message.txt --output message.etm
cryptocore --algorithm aes --mode etm --decrypt --key $key256 --aad 686561646572 --input message.etm --output etm.dec
cmd.exe /c fc /b message.txt etm.dec
Write-Host "Код сравнения EtM: $LASTEXITCODE"
```

### Спринт 7. PBKDF2 и ключи назначения

```powershell
cryptocore derive --help
cryptocore derive --password 'Demo-password-123' --salt 000102030405060708090a0b0c0d0e0f --iterations 100000 --length 32 --output master.key
(Get-Item -LiteralPath master.key).Length
python -c "from pathlib import Path; from cryptocore.kdf import derive_key; m=Path('master.key').read_bytes(); print('Разные ключи назначения:', derive_key(m,'encryption',32) != derive_key(m,'authentication',32))"
```

Ожидается `32` и `True`. Пояснения к соли, итерациям и контекстам такие же,
как в соответствующем разделе Git Bash выше.

### Спринт 8. Тесты и документация

```powershell
Set-Location -LiteralPath $projectRoot
python -m pytest -q tests/test_aes.py tests/test_csprng.py tests/test_openssl_compatibility.py tests/test_gcm_openssl.py tests/test_kdf_openssl.py
```

Открыть README.md, docs/API.md, docs/USERGUIDE.md и TESTING.md в PyCharm.
Остальные пояснения по спринтам находятся в разделе Git Bash выше.

## Полные тесты и подготовка перед защитой

Полный набор лучше прогнать заранее. Последний проверенный прогон занимал
около 3,5 минут: 2938 passed, 4 skipped, покрытие 99,70%.
Четыре пропуска — отдельно включаемые ресурсные проверки больших файлов.
Их предыдущий полный успешный прогон описан в TESTING.md.
Фактические время и число пропусков зависят от окружения и внешних инструментов.

Git Bash, из корня проекта:

```bash
python -m pytest -q --cov --cov-report=term-missing
```

Весь набор вместе с четырьмя ресурсными проверками:

```bash
CRYPTOCORE_RUN_LARGE_TESTS=1 python -m pytest -q --cov --cov-report=term-missing
```

PowerShell, из корня проекта:

```powershell
python -m pytest -q --cov --cov-report=term-missing
```

Вместе с ресурсными проверками:

```powershell
$env:CRYPTOCORE_RUN_LARGE_TESTS = '1'
python -m pytest -q --cov --cov-report=term-missing
Remove-Item Env:CRYPTOCORE_RUN_LARGE_TESTS
```

Ресурсные тесты создают большие временные файлы и требуют свободного места;
для удобной скорости установи extra `speed` согласно DEVELOPMENT.md.
При отсутствии OpenSSL/его библиотеки соответствующие тесты сообщат о пропуске.
Покажи фактический итог своего запуска и причины skips.

Перед защитой проверь: запуск в выбранной оболочке, русский вывод,
демонстрацию с паузами и расположение документов. Ручные файлы находятся
в `$demo_dir` для Bash или `$demoDir` для PowerShell; автоматический сценарий
создаёт собственную временную папку и очищает её при завершении.

## Короткие ответы по реализации

- PyCryptodome предоставляет только одноблочный AES. Режимы, GHASH, SHA,
  HMAC/CMAC и KDF реализованы в проекте.
- Numba — необязательный компилятор собственного кода SHA/PBKDF2. Без него
  есть обычный Python; готовые библиотечные хеши используются как эталоны
  в тестах и демонстрации, а не для вычисления хеша самой утилитой.
- AES имеет блок 16 байт в обоих вариантах. Ключ AES-128 — 16 байт,
  AES-256 — 32 байта. При переданном `--key` вариант определяется его длиной.
- ECB раскрывает повторяющиеся блоки. CBC/CFB/OFB/CTR сами по себе не
  аутентифицируют данные; GCM и EtM добавляют проверку подлинности.
- В GCM повторный nonce с тем же ключом недопустим. Защита фиксированного
  nonce действует на одном экземпляре; уникальность между процессами
  и экземплярами остаётся задачей приложения.
- Атомарная публикация результата сохраняет прежний файл при сбое записи
  или проверки. Python-реализация не обещает постоянное время и полное
  стирание всех копий ключа из памяти.
