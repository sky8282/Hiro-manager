"""Initial SAP setup packet encryption, RSA-OAEP framing, and HMAC tagging."""

from __future__ import annotations

import hashlib
import hmac

from .adi_core import aes_block_encrypt
from .backend import expand_aes128_key

PACKET_LEN = 354


def encrypt_initial_payload(loader_key: bytes, payload_nonce: bytes, padding: bytes,
                            transport_key: bytes, iv: bytes, device_type: int = 66) -> bytes:
    """Encrypt the 48-byte initial SAP setup payload with AES-CBC under ``transport_key``."""
    if len(loader_key) != 16 or len(payload_nonce) != 16 or len(padding) != 11:
        raise ValueError('expected loader key16, nonce16, padding11')
    if len(transport_key) != 16 or len(iv) != 16:
        raise ValueError('expected transport key16 and IV16')
    plaintext = bytearray(48)
    plaintext[0] = 2
    for byte in range(4):
        plaintext[1 + byte] = (device_type >> (24 - 8 * byte)) & 0xFF
    plaintext[5:21] = loader_key
    plaintext[21:37] = payload_nonce
    plaintext[37:48] = padding
    schedule = expand_aes128_key(transport_key)
    previous = bytes(iv)
    ciphertext = bytearray(48)
    for offset in range(0, 48, 16):
        block = bytes(x ^ y for x, y in zip(plaintext[offset:offset + 16], previous))
        previous = aes_block_encrypt(transport_key, block)
        ciphertext[offset:offset + 16] = previous
    return bytes(ciphertext)


def mgf1_sha1(seed: bytes, length: int) -> bytes:
    """Generate ``length`` mask bytes using MGF1 with SHA-1."""
    output = bytearray()
    counter = 0
    while len(output) < length:
        counter_bytes = counter.to_bytes(4, 'big')
        output += hashlib.sha1(seed + counter_bytes).digest()
        counter += 1
    return bytes(output[:length])


def encode_initial_oaep(message: bytes, seed: bytes) -> bytes:
    """Encode ``message`` into a 256-byte RSA-OAEP-SHA1 block using ``seed``."""
    # RSA-2048 OAEP with SHA-1 and an empty label.
    if len(message) > 214 or len(seed) != 20:
        raise ValueError('expected OAEP message up to 214 bytes and a 20-byte seed')
    encoded = bytearray(256)
    label_hash = hashlib.sha1(b'').digest()
    database = bytearray(235)
    database[0:20] = label_hash
    database[len(database) - len(message) - 1] = 1
    database[len(database) - len(message):] = message
    db_mask = mgf1_sha1(seed, len(database))
    for index in range(len(database)):
        database[index] ^= db_mask[index]
    masked_seed = bytes(a ^ b for a, b in zip(seed, mgf1_sha1(bytes(database), len(seed))))
    encoded[1:21] = masked_seed
    encoded[21:] = database
    return bytes(encoded)


def hmac_sha1(key: bytes, message: bytes) -> bytes:
    """Compute the 20-byte HMAC-SHA1 tag of ``message`` under ``key``."""
    return hmac.new(key, message, hashlib.sha1).digest()


def assemble_initial_request(key_identifier: bytes, rsa_block: bytes, iv: bytes,
                             encrypted: bytes, authentication_key: bytes) -> bytes:
    """Assemble the 354-byte initial SAP setup packet with RSA block and HMAC-SHA1."""
    if len(key_identifier) != 8 or len(rsa_block) != 256 or len(iv) != 16:
        raise ValueError('expected key id8, rsa256, iv16')
    if len(encrypted) != 48 or len(authentication_key) != 20:
        raise ValueError('expected ciphertext48 and MAC key20')
    packet = bytearray(PACKET_LEN)
    packet[0] = 1
    packet[1] = 8
    packet[2:10] = key_identifier
    packet[10:266] = rsa_block
    packet[266:282] = iv
    packet[285] = 48
    packet[286:334] = encrypted
    packet[334:354] = hmac_sha1(authentication_key, encrypted)
    return bytes(packet)


def rsa_public(block: bytes, modulus: bytes, exponent: int = 65537) -> bytes:
    """Encrypt an encoded RSA block under ``modulus`` and ``exponent``."""
    value = int.from_bytes(block, 'big')
    power = int.from_bytes(modulus, 'big')
    if value >= power:
        raise ValueError('RSA input must be smaller than the modulus')
    return pow(value, exponent, power).to_bytes(len(modulus), 'big')
