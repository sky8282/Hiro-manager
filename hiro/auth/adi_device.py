"""Android GrandSlam (384-byte) opaque state decoding and device key extraction."""

from __future__ import annotations

from dataclasses import dataclass

from .adi_core import aes_block_decrypt
from .backend import recover_aes128_key
from .tables_gen import TABLES

ANDROID_SECONDARY = bytes(TABLES['adi/data/android_profile_data.hpp:secondary_cipher'])
ANDROID_MIXING_POSITIONS = tuple(TABLES['adi/data/android_profile_data.hpp:mixing_positions'])
ANDROID_KEY_MAP = bytes(TABLES['adi/data/android_profile_data.hpp:key_map'])
ANDROID_KEY_SOURCES = tuple(TABLES['adi/data/android_profile_data.hpp:key_sources'])
ANDROID_KEY_OFFSETS = bytes(TABLES['adi/data/android_profile_data.hpp:key_offsets'])


@dataclass(frozen=True)
class SecondaryCipherParameters:
    """AES-CBC key, IV, whitening, and 4x8 output maps for GrandSlam secondary blocks."""

    key: bytes
    iv: bytes
    whitening: bytes
    output_maps: tuple

    def apply(self, index: int, value: int) -> int:
        """Apply the output byte map selected by ``index % 4`` to ``value``."""
        columns = self.output_maps[index % 4]
        result = 0
        for bit in range(8):
            if (value >> bit) & 1:
                result ^= columns[bit]
        return result & 0xFF


def android_secondary_parameters(data: bytes = ANDROID_SECONDARY) -> SecondaryCipherParameters:
    """Parse the 80-byte Android secondary cipher parameter block."""
    if len(data) != 80:
        raise ValueError('expected the 80-byte android secondary cipher block')
    return SecondaryCipherParameters(
        key=data[0:16],
        iv=data[16:32],
        whitening=data[32:48],
        output_maps=tuple(data[48 + 8 * index:48 + 8 * index + 8] for index in range(4)),
    )


def decode_gsa_secondary(ciphertext: bytes, parameters: SecondaryCipherParameters) -> bytes:
    """Decrypt a GrandSlam secondary state block using ``parameters``."""
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError('secondary cipher input must be complete AES blocks')
    previous = parameters.iv
    out = bytearray(len(ciphertext))
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        plaintext = aes_block_decrypt(parameters.key, block)
        for index in range(16):
            value = plaintext[index] ^ previous[index] ^ parameters.whitening[index]
            out[offset + index] = parameters.apply(index, value)
        previous = block
    return bytes(out)


def _linear(columns: bytes, value: int) -> int:
    result = 0
    for bit in range(8):
        if (value >> bit) & 1:
            result ^= columns[bit]
    return result & 0xFF


def mix_android_key_state(state: bytes) -> bytes:
    """Unmix the 384-byte decoded Android secondary state before key recovery."""
    if len(state) != 384:
        raise ValueError('expected a 384-byte android opaque state')
    value = bytearray((byte ^ 0x46) for byte in state)
    feedback = (value[378] + value[286] + value[106] + value[93]) & 0xFF
    value[74] = (value[74] - feedback) & 0xFF
    for destination in ANDROID_MIXING_POSITIONS:
        current = value[destination]
        selector = feedback & 3
        if selector == 0:
            current = (current + feedback) & 0xFF
        elif selector == 1:
            current = (current - feedback) & 0xFF
        elif selector == 2:
            current ^= feedback
        value[destination] = current
        feedback = ((feedback ^ current) + 0x1B) & 0xFF
    for index in range(384):
        value[index] ^= 0x46
    return bytes(value)


def decode_android_final_round_key(mixed_state: bytes) -> bytes:
    """Extract the 16-byte AES-128 final round key from a mixed 384-byte Android state."""
    if len(mixed_state) != 384:
        raise ValueError('expected a 384-byte mixed state')
    key = bytearray(ANDROID_KEY_OFFSETS)
    stride = len(ANDROID_KEY_SOURCES) // 16
    for index in range(16):
        sources = ANDROID_KEY_SOURCES[stride * index:stride * index + 3]
        key[index] ^= mixed_state[sources[0]] ^ _linear(ANDROID_KEY_MAP, mixed_state[sources[1]] ^ mixed_state[sources[2]])
    return bytes(key)


def decode_android_device_key(opaque_state: bytes) -> bytes:
    """Recover the 16-byte AES-128 OTP device key from a 384-byte Android state."""
    # opaque 384-byte secondary -> AES-128 device key used to key the OTP MAC.
    if len(opaque_state) != 384:
        raise ValueError('expected a 384-byte android opaque state')
    decoded = decode_gsa_secondary(opaque_state, android_secondary_parameters())
    mixed = mix_android_key_state(decoded)
    return recover_aes128_key(decode_android_final_round_key(mixed))