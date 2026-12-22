# Разработка CryptoCore

## Окружение и зависимости

Основной пакет поддерживает Python 3.10+. Проверенная среда спринта 8:
Windows, CPython 3.13.12. Минимальная зависимость — PyCryptodome 3.23.0,
предоставляющая только одноблочный AES. Собственные режимы/SHA/MAC/KDF
не подменяются готовыми криптографическими функциями библиотек.

```text
python -m pip install -e ".[dev,speed]"
python -m pytest -q
```

`requirements/windows-py313.lock` фиксирует прямые и транзитивные зависимости
проверенной среды, включая инструменты сборки/покрытия. В отдельном venv с
CPython 3.13 на Windows:

```text
python -m pip install -r requirements/windows-py313.lock
python -m pip install --no-build-isolation --no-deps -e .
```

Lock не объявляется универсальным для всех ОС/версий Python; на других
платформах установите extras из pyproject и зафиксируйте отдельно фактически
проверенные версии. Базовая установка не требует NumPy/Numba. Их версии в
lock: NumPy 2.5.5, Numba 0.68.1, llvmlite 0.50.0. Разработка: pytest 9.1.1,
pytest-cov 7.0.0, coverage 7.18.0. Setuptools 80.9.0 — backend сборки.
OpenSSL и NIST STS — внешние инструменты, в wheel не входят; их версии и
ограничения проверок приведены в [TESTING](../TESTING.md).

## Необязательное ускорение

Extra `speed` подключает Numba как компилятор собственных раундов SHA-256,
Keccak-f[1600] и цепочки собственного HMAC в PBKDF2. Исходники находятся
в `hash/accelerated_sha256.py`, `hash/accelerated_sha3.py` и
`kdf/accelerated_pbkdf2.py`; операции над словами и раунды реализованы
в проекте. NumPy предоставляет буферы и целые фиксированной разрядности.
Готовые библиотечные SHA, HMAC или PBKDF2 в этих ядрах не вызываются.

Базовая установка обходится без NumPy/Numba. При отсутствии Numba или
`CRYPTOCORE_PURE_PYTHON=1` используются обычные реализации Python.
Сравнение обоих способов исполнения и известных ответов выполняют
`test_hash_acceleration.py`, `test_pbkdf2.py` и `test_jit_kernel_vectors.py`.
Некоторые тесты сравнения и миллионной цепочки специально включают JIT
внутри своего сценария; общий флаг Python не запрещает такие тесты.

## Устройство проекта

`src/cryptocore` содержит библиотеку/CLI. Публичные сигнатуры, форматы и
исключения находятся в [API](API.md). `tests/test_<модуль>.py` объединяют
модульные проверки и известные ответы; `test_cli_*` проверяют CLI,
`test_*openssl*`/`test_hash_compatibility.py` — внешнюю совместимость,
`test_large_*` — отдельно включаемые ресурсные проверки. Плоская структура
тестов сохранена, чтобы существующие команды запуска не менялись.
`tests/vectors/README.md` связывает алгоритмы, источники и тестовые модули.
`scripts` содержит измерения и проверки ресурсов; `docs/examples` —
исполняемую демонстрацию. `project_ru` — локальное исходное задание, не пакет.

## Проверки

Обычный набор — `python -m pytest -q`. Покрытие с ветвлениями:

```text
python -m pytest -q --cov --cov-report=term-missing --cov-report=json:verification_tmp/coverage.json
```

Конфигурация в pyproject учитывает **все** модули `src/cryptocore`, включая
CLI и необязательные ядра; порог совокупного покрытия строк и ветвей — 91%.
Чтобы измерять JIT-ядра, выполняются их Python-тела и отдельно проверяется
совпадение с машинным кодом: compiled Numba не трассируется coverage как Python.
Это покрытие строк/ветвей, а не доказательство перебора всех возможных путей.
HTML-отчёт: добавить `--cov-report=html`. Отчёты и кэши не коммитятся.

Обычный Python:

```powershell
$env:CRYPTOCORE_PURE_PYTHON="1"
python -m pytest -q
Remove-Item Env:CRYPTOCORE_PURE_PYTHON
```

Тесты сравнения JIT временно включают его для проверки обоих способов.
Для bash: `CRYPTOCORE_PURE_PYTHON=1 python -m pytest -q`.
Ресурсные проверки: `CRYPTOCORE_RUN_LARGE_TESTS=1` (bash) либо
`$env:CRYPTOCORE_RUN_LARGE_TESTS="1"` (PowerShell), затем
`python -m pytest -q -s tests/test_large_file_hash.py tests/test_large_file_hmac.py tests/test_large_aad.py`.
Нужны свободное место под файлы >1 ГиБ и дополнительное время.

Переменные внешних эталонов: `CRYPTOCORE_OPENSSL`, `CRYPTOCORE_LIBCRYPTO`,
`CRYPTOCORE_SHA256SUM`, `CRYPTOCORE_SHA3SUM`. Отсутствие внешнего инструмента
пропускает его проверки; ошибочный явный путь считается ошибкой. Для финальной
приёмки проверяйте причины всех skips, фактические результаты — в TESTING.

## Производительность

```text
python scripts/benchmark_aes.py --sizes 1 --repeats 3 --json-output verification_tmp/aes.json
python scripts/benchmark_aes.py --key-size 256 --sizes 1 --repeats 3 --json-output verification_tmp/aes256.json
python scripts/benchmark_hash.py --sizes 1 10 --json-output verification_tmp/hash.json
python scripts/benchmark_kdf.py --iterations 10000 100000 1000000 --json-output verification_tmp/kdf.json
```

AES-128 (по умолчанию) или AES-256 (`--key-size 256`) измеряется в процессе,
шифрование и расшифрование отдельно по всем
режимам; вне таймера проверяется PyCryptodome. Hash-скрипт включает запуск
CLI и внешнего процесса, KDF отдельно отмечает прогрев. Не сравнивайте эти
числа как одинаковые метрики. Не задавайте временные пороги для обычных тестов:
нагрузка и доступность JIT меняют время, математический результат — нет.

## Изменения и ревью

Пишите docstrings для модулей и функций, аннотируйте публичные параметры.
Для изменения алгоритма добавляйте независимый KAT и негативную проверку,
для I/O — отказ записи/публикации и сохранность прежнего результата.
Не создавайте тесты, которые лишь повторяют реализацию. Сохраняйте старые
форматы и команды либо явно описывайте миграцию. Ключи/пароли в тестах
публичны и не должны использоваться для реальных данных. При изменении API
обновляйте API, USERGUIDE и CHANGELOG.

До отправки изменений: релевантные тесты, полный набор, покрытие,
`git diff --check`, демонстрация и проверка установленного wheel при изменении
упаковки. [CONTRIBUTING](../CONTRIBUTING.md) и [SECURITY](../SECURITY.md).

## Сборка и проверка пакета

```text
python -m pip wheel --no-deps --wheel-dir verification_tmp/wheels .
```

Проверяйте wheel из отдельного временного каталога и venv, вне корня исходников:
импорт должен идти из установленного пакета. Запустите известные ответы,
GCM/EtM, `python -m cryptocore derive` и консольную точку входа `cryptocore`.
Сборка стандартно изолирована, backend фиксируется pyproject; не включайте
в пакет `.venv`, результаты измерений, локальные ключи и задания.

## Ограничения аудита

Сравнение тегов использует `secrets.compare_digest`, GCM/EtM проверяют их до
расшифрования. Случайность берётся из ОС. Python и табличный GHASH не дают
постоянного времени; очистка всех копий секретов не гарантируется.
Numba-кэш хранит код, не runtime-ключи, но окружение исполнения должно быть
доверенным. Очистка временных файлов не стирает блоки носителя. Ревью и тесты
не заменяют независимый криптографический аудит; учебная готовность проекта
не означает пригодность для защиты производственных секретов.
