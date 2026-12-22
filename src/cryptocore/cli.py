"""Интерфейс командной строки CryptoCore."""

import argparse
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from secrets import compare_digest

from cryptocore import csprng
from cryptocore.aead import AuthenticationError
from cryptocore.aead.etm import derive_key_material
from cryptocore.aead.etm_files import decrypt_file as decrypt_etm_file
from cryptocore.aead.etm_files import encrypt_file as encrypt_etm_file
from cryptocore.aead.files import decrypt_file as decrypt_gcm_file
from cryptocore.aead.files import encrypt_file as encrypt_gcm_file
from cryptocore.file_io import atomic_output, iter_chunks, read_exact, read_file, write_file
from cryptocore.hash import SHA256, SHA3_256
from cryptocore.kdf import pbkdf2_hmac_sha256
from cryptocore.kdf._validation import MAX_KEY_BYTES
from cryptocore.mac import CMAC, HMAC
from cryptocore.mac.verification import read_expected_mac
from cryptocore.modes.cbc import CiphertextLengthError as CbcCiphertextLengthError
from cryptocore.modes.ecb import CiphertextLengthError as EcbCiphertextLengthError
from cryptocore.padding import PaddingError
from cryptocore.modes.streaming import InputReadError, transform_stream


HASH_ALGORITHMS = {
    "sha256": SHA256,
    "sha3-256": SHA3_256,
}


def _parser_message(message: str) -> str:
    """Переводит стандартную диагностику argparse, сохраняя значения аргументов."""
    argument = re.fullmatch(r"argument (.+?): (.*)", message, re.DOTALL)
    if argument:
        return f"параметр {argument[1]}: {_parser_message(argument[2])}"
    translations = (
        (r"the following arguments are required: (.+)", "обязательные параметры: {0}"),
        (r"one of the arguments (.+) is required", "нужен один из параметров: {0}"),
        (r"unrecognized arguments: (.+)", "неизвестные параметры: {0}"),
        (r"invalid choice: (.+) \(choose from (.+)\)", "недопустимое значение {0}; выберите из: {1}"),
        (r"not allowed with argument (.+)", "нельзя использовать вместе с {0}"),
        (r"expected one argument", "ожидается одно значение"),
        (r"invalid int value: (.+)", "ожидается целое число: {0}"),
        (r"ignored explicit argument (.+)", "этот флаг не принимает значение {0}"),
        (r"ambiguous option: (.+) could match (.+)", "неоднозначный параметр {0}; возможны: {1}"),
    )
    for pattern, template in translations:
        match = re.fullmatch(pattern, message, re.DOTALL)
        if match:
            return template.format(*match.groups())
    return message


class _HelpFormatter(argparse.HelpFormatter):
    """Показывает русский заголовок синтаксиса команд."""

    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix="Использование: " if prefix is None else prefix)


class _ArgumentParser(argparse.ArgumentParser):
    """Локализует справку и ошибки только парсеров CryptoCore."""

    def __init__(self, **kwargs):
        super().__init__(add_help=False, formatter_class=_HelpFormatter, **kwargs)
        self._optionals.title = "Параметры"
        self.add_argument("-h", "--help", action="help", help="показать эту справку и выйти")

    def error(self, message):
        """Сохраняет стандартный код ошибки аргументов и поток stderr."""
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: ошибка: {_parser_message(message)}\n")


def parse_key(value: str) -> bytes:
    """Проверка и преобразование ключа AES-128 или AES-256."""
    if len(value) not in (32, 64):
        raise argparse.ArgumentTypeError(
            "ключ должен содержать ровно 32 или 64 шестнадцатеричных символа"
        )
    if any(character not in "0123456789abcdefABCDEF" for character in value):
        raise argparse.ArgumentTypeError(
            "ключ должен содержать только шестнадцатеричные символы (0-9, a-f, A-F)"
        )
    return bytes.fromhex(value)


def parse_iv(value: str) -> bytes:
    """Проверка и преобразование вектора инициализации AES."""
    if len(value) != 32:
        raise argparse.ArgumentTypeError(
            "IV должен содержать ровно 32 шестнадцатеричных символа"
        )
    if any(character not in "0123456789abcdefABCDEF" for character in value):
        raise argparse.ArgumentTypeError(
            "IV должен содержать только шестнадцатеричные символы (0-9, a-f, A-F)"
        )
    return bytes.fromhex(value)


def parse_mac_key(value: str) -> bytes:
    """Разбор hex-ключа MAC произвольной длины."""
    if len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise argparse.ArgumentTypeError("ключ MAC должен содержать чётное число шестнадцатеричных символов")
    return bytes.fromhex(value)


def parse_aad(value: str) -> bytes:
    """Строгий hex, включая пустую строку, без пробелов и префикса 0x."""
    if len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise argparse.ArgumentTypeError("AAD должен содержать чётное число шестнадцатеричных символов")
    return bytes.fromhex(value)


def parse_nonce(value: str) -> bytes:
    """Разбирает ровно 12 байт GCM nonce из строгой hex-строки."""
    if len(value) != 24 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise argparse.ArgumentTypeError("nonce GCM должен содержать ровно 24 шестнадцатеричных символа")
    return bytes.fromhex(value)


def is_predictable_key(key: bytes) -> bool:
    """Проверка ключа на простые предсказуемые последовательности."""
    repeated = len(set(key)) == 1
    increasing = all(next_byte == byte + 1 for byte, next_byte in zip(key, key[1:]))
    decreasing = all(next_byte == byte - 1 for byte, next_byte in zip(key, key[1:]))
    return repeated or increasing or decreasing


def build_encryption_parser() -> argparse.ArgumentParser:
    """Создание парсера аргументов шифрования."""
    parser = _ArgumentParser(
        prog="cryptocore",
        description="Шифрование и расшифрование файлов с AES-128 или AES-256.",
        epilog='Для хеширования и MAC: "cryptocore dgst". Для получения ключей: "cryptocore derive".',
    )
    parser.add_argument("--algorithm", choices=["aes"], required=True, help="алгоритм шифрования: AES")
    parser.add_argument(
        "--mode", choices=["ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm"], required=True,
        help="режим работы AES; GCM и EtM также проверяют подлинность",
    )

    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--encrypt", action="store_true", help="зашифровать файл")
    operation.add_argument("--decrypt", action="store_true", help="расшифровать файл")

    parser.add_argument("--key", type=parse_key, help="ключ AES: 32 или 64 шестнадцатеричных символа")
    parser.add_argument(
        "--key-size", type=int, choices=[128, 256],
        help="размер ключа в битах; определяется по --key, при генерации по умолчанию 128",
    )
    initialization = parser.add_mutually_exclusive_group()
    initialization.add_argument("--iv", help="IV в hex для расшифрования; для GCM аналог --nonce")
    initialization.add_argument("--nonce", type=parse_nonce, help="12-байтный nonce GCM в hex для расшифрования")
    associated = parser.add_mutually_exclusive_group()
    associated.add_argument("--aad", type=parse_aad, help="связанные данные GCM/EtM в hex")
    associated.add_argument("--aad-file", help="файл связанных данных GCM/EtM; читается частями")
    parser.add_argument("--input", required=True, dest="input_path", help="путь к входному файлу")
    parser.add_argument("--output", dest="output_path", help="путь к выходному файлу; по умолчанию <input>.enc или <input>.dec")
    return parser


def build_digest_parser() -> argparse.ArgumentParser:
    """Создание парсера аргументов хеширования."""
    parser = _ArgumentParser(
        prog="cryptocore dgst",
        description="Вычисление хеша файла, создание и проверка HMAC или CMAC.",
    )
    parser.add_argument(
        "--algorithm", choices=[*HASH_ALGORITHMS, "aes"], help="хеш-функция; aes используется с --cmac"
    )
    mac_mode = parser.add_mutually_exclusive_group()
    mac_mode.add_argument("--hmac", action="store_true", help="вычислить HMAC-SHA256")
    mac_mode.add_argument("--cmac", action="store_true", help="вычислить AES-128/256-CMAC")
    parser.add_argument("--key", type=parse_mac_key, help="ключ MAC в шестнадцатеричном виде")
    parser.add_argument("--input", required=True, dest="input_path", help="путь к входному файлу; - для стандартного ввода")
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", dest="output_path", help="записать результат в файл вместо терминала")
    destination.add_argument("--verify", dest="verify_path", help="проверить MAC по сохранённому значению из файла")
    return parser


def _run_digest(argv: Sequence[str]) -> int:
    """Вычисление хеша файла или стандартного ввода."""
    parser = build_digest_parser()
    args = parser.parse_args(argv)
    is_mac = args.hmac or args.cmac
    if is_mac:
        if args.key is None:
            parser.error("с --hmac или --cmac обязателен --key")
        if args.hmac:
            if args.algorithm not in (None, "sha256"):
                parser.error("--hmac поддерживает только --algorithm sha256")
            hash_object = HMAC(args.key)
        else:
            if args.algorithm not in (None, "aes"):
                parser.error("--cmac поддерживает только --algorithm aes")
            if len(args.key) not in (16, 32):
                parser.error("ключ AES-CMAC должен содержать ровно 32 или 64 шестнадцатеричных символа")
            hash_object = CMAC(args.key)
    else:
        if args.verify_path is not None:
            parser.error("--verify требует --hmac или --cmac")
        if args.key is not None:
            parser.error("--key требует --hmac или --cmac")
        if args.algorithm not in HASH_ALGORITHMS:
            parser.error("обязателен --algorithm")
        hash_object = HASH_ALGORITHMS[args.algorithm]()

    try:
        if args.input_path == "-":
            for chunk in iter_chunks(sys.stdin.buffer):
                hash_object.update(chunk)
        else:
            with Path(args.input_path).open("rb") as input_file:
                for chunk in iter_chunks(input_file):
                    hash_object.update(chunk)
    except FileNotFoundError:
        print(
            f"ошибка: входной файл не найден: {args.input_path}",
            file=sys.stderr,
        )
        return 1
    except PermissionError:
        print(
            f"ошибка: нет прав на чтение: {args.input_path}",
            file=sys.stderr,
        )
        return 1
    except OSError:
        print(f"ошибка: не удалось прочитать входной файл: {args.input_path}", file=sys.stderr)
        return 1

    if args.verify_path is not None:
        return _verify_mac(args.verify_path, hash_object.digest(), "HMAC" if args.hmac else "CMAC")

    separator = " " if is_mac else "  "
    result = f"{hash_object.hexdigest()}{separator}{args.input_path}\n"
    if args.output_path is None:
        print(result, end="")
        return 0

    try:
        write_file(args.output_path, result.encode("utf-8"))
    except FileNotFoundError:
        print(
            f"ошибка: выходной каталог не существует: {args.output_path}",
            file=sys.stderr,
        )
        return 1
    except PermissionError:
        print(
            f"ошибка: нет прав на запись: {args.output_path}",
            file=sys.stderr,
        )
        return 1
    except OSError:
        print(f"ошибка: не удалось записать выходной файл: {args.output_path}", file=sys.stderr)
        return 1

    return 0


def _verify_mac(path: str, actual: bytes, label: str) -> int:
    """Проверяет полный MAC и сообщает только об общем результате."""
    try:
        expected = read_expected_mac(path, len(actual))
    except (OSError, UnicodeError, ValueError):
        print(f"ошибка: не удалось прочитать ожидаемый MAC из файла: {path}", file=sys.stderr)
        return 1
    if compare_digest(actual, expected):
        print(f"[OK] Проверка {label} успешна")
        return 0
    print(f"[ERROR] Проверка {label} не пройдена", file=sys.stderr)
    return 1


def _file_aad(path):
    """Открывает бинарный AAD лениво и выдаёт ограниченные части."""
    with Path(path).open("rb") as source:
        yield from iter_chunks(source)


def _positive_argument(value):
    """Разбирает положительное целое для параметров KDF."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("ожидается положительное целое число") from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError("ожидается положительное целое число")
    return parsed


def _derive_length(value):
    """Проверяет длину ключа в пределах 32-битного счётчика PBKDF2."""
    parsed = _positive_argument(value)
    if parsed > MAX_KEY_BYTES:
        raise argparse.ArgumentTypeError("длина превышает предел 32-битного счётчика блоков")
    return parsed


def _parse_salt(value):
    """Разбирает бинарную соль из чётного hex без пробелов."""
    if len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise argparse.ArgumentTypeError("соль должна содержать чётное число шестнадцатеричных символов")
    return bytes.fromhex(value)


def build_derive_parser():
    """Создаёт парсер PBKDF2 с единственным источником пароля."""
    parser = _ArgumentParser(prog="cryptocore derive", description="Получение ключа из пароля с PBKDF2-HMAC-SHA256.")
    password = parser.add_mutually_exclusive_group(required=True)
    password.add_argument("--password", help="пароль; кодируется в UTF-8")
    password.add_argument("--password-file", help="прочитать пароль из файла, включая байты перевода строк")
    password.add_argument("--password-env", help="имя переменной окружения с паролем")
    parser.add_argument("--salt", type=_parse_salt, help="соль в hex; по умолчанию 16 случайных байт")
    parser.add_argument("--iterations", type=_positive_argument, default=100000, help="число итераций; по умолчанию 100000")
    parser.add_argument("--length", type=_derive_length, default=32, help="длина ключа в байтах; по умолчанию 32")
    parser.add_argument("--algorithm", choices=["pbkdf2"], default="pbkdf2", help="алгоритм получения ключа: PBKDF2")
    parser.add_argument("--output", dest="output_path", help="записать бинарный ключ в файл; ключ и соль также выводятся в терминал")
    return parser


def _run_derive(argv):
    """Получает ключ, очищает свою копию пароля и публикует результат."""
    args = build_derive_parser().parse_args(argv)
    password = bytearray()
    try:
        if args.password_file is not None:
            password.extend(read_file(args.password_file))
        elif args.password_env is not None:
            value = os.environ.get(args.password_env)
            if value is None:
                raise ValueError("переменная окружения с паролем не задана")
            password.extend(value.encode("utf-8"))
            del value
        else:
            password.extend(args.password.encode("utf-8"))
        args.password = None
        salt = args.salt if args.salt is not None else csprng.generate_random_bytes(16)
        key = pbkdf2_hmac_sha256(password, salt, args.iterations, args.length)
    except (OSError, ValueError, UnicodeError, csprng.RandomGenerationError) as error:
        print(f"ошибка: не удалось получить ключ: {error}", file=sys.stderr)
        return 1
    finally:
        # Удаляет нашу изменяемую копию; Python/argv/env могут хранить другие копии.
        password[:] = bytes(len(password))
        args.password = None
    if args.output_path is not None:
        try:
            with atomic_output(args.output_path) as output:
                output.write(key)
        except OSError as error:
            print(f"ошибка: не удалось записать ключ: {error}", file=sys.stderr)
            return 1
    print(f"{key.hex()}  {salt.hex()}")
    return 0


def _run_gcm(args, automatic_output):
    """Выполняет потоковый GCM или EtM с общим отказом аутентификации."""
    if automatic_output and Path(args.output_path).exists():
        print(f"ошибка: выходной файл уже существует: {args.output_path}", file=sys.stderr)
        return 1
    aad = _file_aad(args.aad_file) if args.aad_file is not None else (args.aad or b"")
    generated = args.key is None
    try:
        if generated:
            args.key = csprng.generate_random_bytes(args.key_size // 8)
        elif is_predictable_key(args.key):
            print("предупреждение: ключ выглядит предсказуемым", file=sys.stderr)
        if args.mode == "etm":
            material = derive_key_material(args.key)
            operation = encrypt_etm_file if args.encrypt else decrypt_etm_file
            operation(material, args.input_path, args.output_path, aad, exclusive=automatic_output)
        elif args.encrypt:
            encrypt_gcm_file(args.key, args.input_path, args.output_path, aad,
                             exclusive=automatic_output)
        else:
            decrypt_gcm_file(args.key, args.input_path, args.output_path, aad,
                             nonce=args.nonce if args.nonce is not None else args.iv,
                             exclusive=automatic_output)
    except AuthenticationError:
        print("[ERROR] Проверка подлинности не пройдена: неверный ключ, AAD или изменённые данные", file=sys.stderr)
        return 1
    except (OSError, ValueError, csprng.RandomGenerationError) as error:
        print(f"ошибка: не удалось обработать файлы: {error}", file=sys.stderr)
        return 1
    if generated:
        print(f"[INFO] Сгенерирован случайный ключ: {args.key.hex()}")
    if args.decrypt:
        print("[SUCCESS] Расшифрование успешно завершено")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Запуск CLI и возврат кода завершения."""
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "dgst":
        return _run_digest(argv[1:])
    if argv and argv[0] == "derive":
        return _run_derive(argv[1:])

    parser = build_encryption_parser()
    args = parser.parse_args(argv)

    if args.key_size is None:
        args.key_size = len(args.key) * 8 if args.key is not None else 128
    elif args.key is not None and len(args.key) * 8 != args.key_size:
        parser.error("длина --key не соответствует --key-size")

    if args.decrypt and args.key is None:
        parser.error("для --decrypt обязателен --key")
    if args.nonce is not None:
        if args.mode != "gcm":
            parser.error("--nonce поддерживается только для GCM")
        if args.encrypt:
            parser.error("--nonce можно использовать только с --decrypt")
    if args.mode not in ("gcm", "etm") and (args.aad is not None or args.aad_file is not None):
        parser.error("--aad и --aad-file требуют --mode gcm или etm")
    if args.mode == "etm" and args.iv is not None:
        parser.error("--iv не поддерживается для EtM; аутентифицируемый IV хранится в пакете")
    if args.iv is not None:
        try:
            args.iv = parse_nonce(args.iv) if args.mode == "gcm" else parse_iv(args.iv)
        except argparse.ArgumentTypeError as error:
            parser.error(str(error))
    if args.iv is not None and args.encrypt:
        parser.error("--iv можно использовать только с --decrypt")
    if args.iv is not None and args.mode == "ecb":
        parser.error("--iv не поддерживается для ECB")

    automatic_output = args.output_path is None
    if automatic_output:
        suffix = ".enc" if args.encrypt else ".dec"
        args.output_path = f"{args.input_path}{suffix}"

    if args.mode in ("gcm", "etm"):
        return _run_gcm(args, automatic_output)

    try:
        source = Path(args.input_path).open("rb")
    except FileNotFoundError:
        print(f"ошибка: входной файл не найден: {args.input_path}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"ошибка: нет прав на чтение: {args.input_path}", file=sys.stderr)
        return 1
    except OSError:
        print(f"ошибка: не удалось прочитать входной файл: {args.input_path}", file=sys.stderr)
        return 1

    try:
        if automatic_output and Path(args.output_path).exists():
            print(f"ошибка: выходной файл уже существует: {args.output_path}", file=sys.stderr)
            return 1
        if args.key is not None and is_predictable_key(args.key):
            print("предупреждение: ключ выглядит предсказуемым", file=sys.stderr)

        iv = None
        if args.encrypt:
            if args.mode != "ecb":
                iv = csprng.generate_random_bytes(16)
            if args.key is None:
                args.key = csprng.generate_random_bytes(args.key_size // 8)
                print(f"[INFO] Сгенерирован случайный ключ: {args.key.hex()}")
        elif args.mode != "ecb":
            try:
                iv = args.iv if args.iv is not None else read_exact(source, 16)
            except OSError as error:
                raise InputReadError(str(error)) from error
            if len(iv) != 16:
                print(f"ошибка: входной файл слишком короткий для 16-байтного IV: {args.input_path}",
                      file=sys.stderr)
                return 1

        # Источник закрывается до публикации, включая случай input == output.
        with atomic_output(args.output_path, exclusive=automatic_output) as output:
            with source:
                if args.encrypt and iv is not None:
                    output.write(iv)
                transform_stream(source, output, args.mode, args.key, iv, decrypt=args.decrypt)
    except csprng.RandomGenerationError:
        print("ошибка: не удалось получить случайные байты от ОС", file=sys.stderr)
        return 1
    except PaddingError:
        print("ошибка: неверное дополнение PKCS#7 (неверный ключ или повреждённые данные)", file=sys.stderr)
        return 1
    except (EcbCiphertextLengthError, CbcCiphertextLengthError):
        print("ошибка: длина шифротекста должна быть положительной и кратной 16 байтам", file=sys.stderr)
        return 1
    except FileExistsError:
        print(f"ошибка: выходной файл уже существует: {args.output_path}", file=sys.stderr)
        return 1
    except InputReadError:
        print(f"ошибка: не удалось прочитать входной файл: {args.input_path}", file=sys.stderr)
        return 1
    except FileNotFoundError:
        print(f"ошибка: выходной каталог не существует: {args.output_path}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"ошибка: нет прав на запись: {args.output_path}", file=sys.stderr)
        return 1
    except OSError:
        print(f"ошибка: не удалось записать выходной файл: {args.output_path}", file=sys.stderr)
        return 1
    finally:
        source.close()
    return 0
