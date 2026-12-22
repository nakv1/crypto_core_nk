"""Операции AES-128 и AES-256 над одним блоком через PyCryptodome."""

from Crypto.Cipher import AES

BLOCK_SIZE = 16


class AESBlockCipher:
    """Одноблочный AES с выбором варианта по длине ключа и одним расписанием."""

    def __init__(self, key: bytes):
        """Проверяет ключ длиной 16 или 32 байта и создаёт расписание AES."""
        if len(key) not in (16, 32):
            raise ValueError("AES key must be exactly 16 or 32 bytes")
        self._cipher = AES.new(key, AES.MODE_ECB)

    def encrypt_block(self, block: bytes) -> bytes:
        """Возвращает ровно 16 байт шифртекста для одного блока."""
        if len(block) != BLOCK_SIZE:
            raise ValueError("AES block must be exactly 16 bytes")
        return self._cipher.encrypt(block)

    def decrypt_block(self, block: bytes) -> bytes:
        """Возвращает ровно 16 байт открытого текста для одного блока."""
        if len(block) != BLOCK_SIZE:
            raise ValueError("AES block must be exactly 16 bytes")
        return self._cipher.decrypt(block)


class AES128(AESBlockCipher):
    """Одноблочный AES-128 со строгим размером ключа 16 байт."""

    def __init__(self, key: bytes):
        """Проверяет ключ AES-128 и создаёт его расписание."""
        if len(key) != 16:
            raise ValueError("AES-128 key must be exactly 16 bytes")
        super().__init__(key)


class AES256(AESBlockCipher):
    """Одноблочный AES-256 со строгим размером ключа 32 байта."""

    def __init__(self, key: bytes):
        """Проверяет ключ AES-256 и создаёт его расписание."""
        if len(key) != 32:
            raise ValueError("AES-256 key must be exactly 32 bytes")
        super().__init__(key)


def encrypt_block(key: bytes, block: bytes) -> bytes:
    """Шифрование одного 16-байтного блока AES-128 или AES-256."""
    return AESBlockCipher(key).encrypt_block(block)


def decrypt_block(key: bytes, block: bytes) -> bytes:
    """Расшифрование одного 16-байтного блока AES-128 или AES-256."""
    return AESBlockCipher(key).decrypt_block(block)
