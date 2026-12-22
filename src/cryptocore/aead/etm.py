"""Encrypt-then-MAC: собственные AES-CTR и HMAC-SHA256.

Пакет: IV[16] || ciphertext || HMAC[32]. MAC покрывает версию схемы,
ключ AES, IV, ciphertext, AAD и две 64-битные длины в байтах. Фрейминг исключает
перенос байтов между ciphertext и AAD без изменения MAC.
"""

from secrets import compare_digest

from cryptocore import csprng
from cryptocore.aead import AuthenticationError, aad_chunks
from cryptocore.mac import HMAC
from cryptocore.modes import ctr

_DOMAIN = b"CryptoCore-EtM-CTR-HMAC-SHA256-v1\x00"


def derive_key_material(master_key: bytes) -> bytes:
    """Получает 48/64 байта материала из мастер-ключа 16/32 байта по разным меткам."""
    from cryptocore.kdf import derive_key

    if not isinstance(master_key, (bytes, bytearray, memoryview)):
        raise TypeError("master key must be bytes-like")
    master_key = bytes(master_key)
    if len(master_key) not in (16, 32):
        raise ValueError("EtM master key must be exactly 16 or 32 bytes")
    return (derive_key(master_key, "CryptoCore/EtM/encryption", len(master_key))
            + derive_key(master_key, "CryptoCore/EtM/authentication", 32))


class EncryptThenMAC:
    """48/64 байта материала: 16/32 для AES-128/256, последние 32 для HMAC."""

    def __init__(self, key_material: bytes | bytearray | memoryview):
        """Разделяет 48 или 64 байта материала на AES-ключ и ключ HMAC."""
        if not isinstance(key_material, (bytes, bytearray, memoryview)):
            raise TypeError("key material must be bytes-like")
        key_material = bytes(key_material)
        if len(key_material) not in (48, 64):
            raise ValueError("EtM requires exactly 48 or 64 bytes of key material")
        self._encryption_key = key_material[:-32]
        self._mac_key = key_material[-32:]

    def _tag(self, body, aad):
        """Аутентифицирует домен, обе части ключа, IV, данные и границы полей."""
        mac = self._new_mac(body[:16])
        mac.update(body[16:])
        return self._finish_tag(mac, len(body) - 16, aad)

    def _new_mac(self, iv):
        """Начинает неизменённый формат MAC с домена, AES-ключа и IV."""
        mac = HMAC(self._mac_key)
        mac.update(_DOMAIN)
        # Привязка к AES-части материала: её замена тоже вызывает отказ MAC.
        mac.update(self._encryption_key)
        mac.update(iv)
        return mac

    @staticmethod
    def _finish_tag(mac, data_length, aad):
        """Завершает MAC потоковым AAD и длинами полей в прежнем порядке."""
        aad_length = 0
        for chunk in aad_chunks(aad):
            aad_length += len(chunk)
            if aad_length >= 1 << 64:
                raise ValueError("AAD is too long")
            mac.update(chunk)
        mac.update(data_length.to_bytes(8, "big"))
        mac.update(aad_length.to_bytes(8, "big"))
        return mac.digest()

    def encrypt(self, plaintext: bytes, aad=b"") -> bytes:
        """Генерирует новый IV при каждом вызове; возвращает полный пакет."""
        iv = csprng.generate_random_bytes(16)
        body = iv + ctr.encrypt(self._encryption_key, iv, plaintext)
        return body + self._tag(body, aad)

    def decrypt(self, packet: bytes, aad=b"") -> bytes:
        """Проверяет полный MAC до вызова расшифрования CTR."""
        packet = bytes(packet)
        if len(packet) < 48:
            raise AuthenticationError("authentication failed")
        body, tag = packet[:-32], packet[-32:]
        if not compare_digest(self._tag(body, aad), tag):
            raise AuthenticationError("authentication failed")
        return ctr.decrypt(self._encryption_key, body[:16], body[16:])
