"""CPIM provisioning request message assembly and body encryption helpers."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .adi_core import aes_block_decrypt, aes_block_encrypt


@dataclass(frozen=True)
class BodyEntropy:
    """Random nonces and padding supplied by caller for a provisioning request body."""

    session_random: bytes
    first_nonce: bytes
    second_nonce: bytes
    padding: bytes


@dataclass(frozen=True)
class CipherParameters:
    """AES-CBC key, IV, and 16-byte input mask for encrypting provisioning selector data."""

    key: bytes
    iv: bytes
    input_mask: bytes


def make_body(encrypted_material: bytes, device_tag: bytes, entropy: BodyEntropy, dsid: int,
              unix_seconds: int, platform: int = 2) -> bytes:
    """Build the 160-byte plaintext provisioning start body."""
    if len(encrypted_material) != 32 or len(device_tag) != 20:
        raise ValueError('expected 32 bytes of material and a 20-byte device tag')
    if len(entropy.session_random) != 32 or len(entropy.first_nonce) != 20:
        raise ValueError('invalid provisioning body entropy lengths')
    if len(entropy.second_nonce) != 20 or len(entropy.padding) != 12:
        raise ValueError('invalid provisioning body entropy lengths')
    body = bytearray(160)
    body[0:4] = (32).to_bytes(4, 'big')
    body[4:36] = encrypted_material
    body[36:40] = (32).to_bytes(4, 'big')
    body[40:72] = entropy.session_random
    body[72:92] = device_tag
    body[92:112] = entropy.first_nonce
    body[112:132] = entropy.second_nonce
    body[132:140] = (dsid & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'big')
    body[140:144] = (unix_seconds & 0xFFFFFFFF).to_bytes(4, 'big')
    body[144:148] = (platform & 0xFFFFFFFF).to_bytes(4, 'big')
    body[148:160] = entropy.padding
    return bytes(body)


def encrypt_input(data: bytes, parameters: CipherParameters) -> bytes:
    """Encrypt a 32-byte provisioning input block under ``parameters``."""
    if len(data) != 32:
        raise ValueError('expected a 32-byte provisioning input')
    previous = parameters.iv
    out = bytearray(32)
    for offset in range(0, 32, 16):
        block = bytes(
            data[offset + index] ^ parameters.input_mask[index] ^ previous[index]
            for index in range(16)
        )
        previous = aes_block_encrypt(parameters.key, block)
        out[offset:offset + 16] = previous
    return bytes(out)


def assemble_cpim(nonce: bytes, response: bytes, echoed_server_field: bytes) -> bytes:
    """Pack ``nonce``, encrypted ``response``, and ``echoed_server_field`` into a 276-byte CPIM packet."""
    if len(nonce) != 16 or len(response) != 192 or len(echoed_server_field) != 60:
        raise ValueError('invalid CPIM field lengths')
    packet = bytearray(276)
    packet[3] = 5
    packet[4:20] = nonce
    packet[23] = 160
    packet[24:216] = response
    packet[216:276] = echoed_server_field
    return bytes(packet)


def decrypt_digest_parameter(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt the 16-byte server challenge digest parameter using AES-ECB."""
    if len(ciphertext) != 16 or len(key) != 16:
        raise ValueError('digest parameter and key must be 16 bytes')
    return aes_block_decrypt(key, ciphertext)


def payload_digest(ciphertext: bytes, parameter: bytes, suffix: bytes) -> bytes:
    """Compute the SHA-256 integrity tag over ``ciphertext``, ``parameter``, and ``suffix``."""
    if len(ciphertext) != 160 or len(parameter) != 16 or len(suffix) != 24:
        raise ValueError('invalid provisioning payload digest inputs')
    return hashlib.sha256(ciphertext + parameter + suffix).digest()


def make_payload(ciphertext: bytes, parameter: bytes, suffix: bytes) -> bytes:
    """Append the 32-byte ``payload_digest`` to the 160-byte encrypted response body."""
    return bytes(ciphertext) + payload_digest(ciphertext, parameter, suffix)


def encrypt_response_body(plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
    """Encrypt the 160-byte provisioning start body using AES-CBC under ``key`` and ``nonce``."""
    if len(plaintext) != 160 or len(nonce) != 16:
        raise ValueError('expected a 160-byte body and a 16-byte nonce')
    previous = bytes(nonce)
    out = bytearray(160)
    for offset in range(0, 160, 16):
        block = bytes(plaintext[offset + index] ^ previous[index] for index in range(16))
        previous = aes_block_encrypt(key, block)
        out[offset:offset + 16] = previous
    return bytes(out)
