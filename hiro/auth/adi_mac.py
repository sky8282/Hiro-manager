"""macOS (400-byte GrandSlam) device key and OTP derivation.

The reference implementation keeps a separate cipher block, key mixing map and
hash for macOS profiles; every constant here is generated from its headers, so
this module is a line-for-line port rather than a reimplementation.
"""
from __future__ import annotations

from .adi_core import (
    MASK32,
    compute_otp_mac,
    expand_arithmetic_digest,
    store_counter_message,
)
from .adi_device import SecondaryCipherParameters, _linear, decode_gsa_secondary
from .backend import recover_aes128_key
from .tables_gen import TABLES

MAC_SECONDARY = bytes(TABLES['adi/data/mac_profile_data.hpp:secondary_cipher'])
MAC_MIXING_POSITIONS = tuple(TABLES['adi/data/mac_profile_data.hpp:mixing_positions'])
MAC_KEY_MAP = bytes(TABLES['adi/data/mac_profile_data.hpp:key_map'])
MAC_KEY_SOURCES = tuple(TABLES['adi/data/mac_profile_data.hpp:key_sources'])
MAC_KEY_OFFSETS = bytes(TABLES['adi/data/mac_profile_data.hpp:key_offsets'])
MAC_INITIAL_STATE = tuple(TABLES['adi/data/mac_hash_data.hpp:initial_state'])
MAC_ROUND_CONSTANTS = tuple(TABLES['adi/data/mac_hash_data.hpp:round_constants'])


def mac_secondary_parameters(data: bytes = MAC_SECONDARY) -> SecondaryCipherParameters:
    """Parse the 80-byte macOS secondary cipher parameter block."""
    if len(data) != 80:
        raise ValueError('expected the 80-byte mac secondary cipher block')
    return SecondaryCipherParameters(
        key=data[0:16],
        iv=data[16:32],
        whitening=data[32:48],
        output_maps=tuple(data[48 + 8 * index:48 + 8 * index + 8] for index in range(4)),
    )


def mix_mac_key_state(state: bytes) -> bytes:
    """Unmix the 400-byte decoded macOS secondary state before key recovery."""
    if len(state) != 400:
        raise ValueError('expected a 400-byte mac opaque state')
    value = bytearray(byte ^ 0x4D for byte in state)
    feedback = (value[14] + value[292] + value[290] + value[319]) & 0xFF
    value[108] = (value[108] - feedback) & 0xFF
    for destination in MAC_MIXING_POSITIONS:
        current = value[destination]
        action = feedback & 7
        if action == 0:
            current = (current - feedback) & 0xFF
        elif action == 1:
            current = (current + feedback) & 0xFF
        elif action in (2, 3):
            current ^= feedback
        value[destination] = current
        feedback = ((feedback ^ current) + 0x12) & 0xFF
    return bytes(byte ^ 0x4D for byte in value)


def decode_mac_final_round_key(mixed_state: bytes) -> bytes:
    """Extract the 16-byte AES-128 final round key from a mixed 400-byte macOS state."""
    key = bytearray(MAC_KEY_OFFSETS)
    for index in range(16):
        base = index * 4
        sources = MAC_KEY_SOURCES[base:base + 4]
        encoded = (mixed_state[sources[1]] ^ mixed_state[sources[2]]
                   ^ mixed_state[sources[3]])
        key[index] ^= mixed_state[sources[0]] ^ _linear(MAC_KEY_MAP, encoded)
    return bytes(key)


def decode_mac_device_key(opaque_state: bytes) -> bytes:
    """Recover the 16-byte AES-128 OTP device key from a 400-byte macOS state."""
    if len(opaque_state) != 400:
        raise ValueError('expected a 400-byte mac opaque state')
    decoded = decode_gsa_secondary(opaque_state, mac_secondary_parameters())
    return recover_aes128_key(decode_mac_final_round_key(mix_mac_key_state(decoded)))


def _rotate_right(value: int, count: int) -> int:
    value &= MASK32
    return ((value >> count) | (value << (32 - count))) & MASK32


def _mac_hash_round(state, message: int, constant: int):
    a, b, c, d, e, f, g, h = state
    sigma_e = (_rotate_right(e, 6) - _rotate_right(e, 11) + _rotate_right(e, 25)) & MASK32
    first = ((sigma_e ^ h) + 2 * g - e - (f ^ e) + constant - message) & MASK32
    mixed_abc = ((a ^ b) - (a ^ c) + c - b) & MASK32
    second = (_rotate_right(a, 2) ^ _rotate_right(a, 13) ^ _rotate_right(a, 22)
              ^ mixed_abc) & MASK32
    return ((first + second) & MASK32, a, b, c, (d + first) & MASK32, e, f, g)


def _mac_hash_schedule_word(oldest: int, fifteen: int, seven: int, two: int) -> int:
    first = ((_rotate_right(fifteen, 7) ^ _rotate_right(fifteen, 18))
             - (fifteen >> 3)) & MASK32
    second = (_rotate_right(two, 17) ^ _rotate_right(two, 19) ^ (two >> 10)) & MASK32
    return (oldest + (first ^ seven ^ second)) & MASK32


def _mac_hash_compress(initial, block: bytes):
    words = [int.from_bytes(block[index * 4:index * 4 + 4], 'big') for index in range(16)]
    for index in range(16, 64):
        words.append(_mac_hash_schedule_word(
            words[index - 16], words[index - 15], words[index - 7], words[index - 2]))
    state = initial
    for index, word in enumerate(words):
        state = _mac_hash_round(state, word, MAC_ROUND_CONSTANTS[index])
    return (
        (state[0] - initial[0]) & MASK32,
        state[1] ^ initial[1],
        (state[2] - initial[2]) & MASK32,
        state[3] ^ initial[3],
        (state[4] + initial[4]) & MASK32,
        state[5] ^ initial[5],
        (state[6] - initial[6]) & MASK32,
        (state[7] - initial[7]) & MASK32,
    )


def mac_hash(message: bytes) -> bytes:
    """Compute the 32-byte macOS profile custom digest of ``message``."""
    state = MAC_INITIAL_STATE
    complete = len(message) - len(message) % 64
    for offset in range(0, complete, 64):
        state = _mac_hash_compress(state, message[offset:offset + 64])
    tail = bytearray(128)
    remaining = len(message) - complete
    tail[:remaining] = message[complete:]
    tail[remaining] = 0x80
    padded = 64 if remaining < 56 else 128
    bit_length = len(message) * 8
    for byte in range(8):
        tail[padded - 1 - byte] = (bit_length >> (byte * 8)) & 0xFF
    for offset in range(0, padded, 64):
        state = _mac_hash_compress(state, bytes(tail[offset:offset + 64]))
    return b''.join(word.to_bytes(4, 'big') for word in state)


def derive_mac_hash_material(seed: bytes, counter: int):
    """Derive the three macOS OTP hash inputs from ``seed`` and ``counter``."""
    seed_hash = mac_hash(seed)
    return (
        seed_hash,
        mac_hash(expand_arithmetic_digest(seed_hash)),
        mac_hash(store_counter_message(seed, counter)),
    )


def generate_mac_otp(seed: bytes, counter: int, device_key: bytes) -> bytes:
    """Compute the 16-byte macOS OTP MAC from ``seed``, ``counter``, and ``device_key``."""
    return compute_otp_mac(derive_mac_hash_material(seed, counter), device_key)
