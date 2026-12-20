"""Core AES block primitives, Android custom hash, and OTP header helpers."""

from __future__ import annotations

import base64
from typing import Sequence

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .tables_gen import TABLES

MASK32 = 0xFFFFFFFF


def _rotr32(value: int, count: int) -> int:
    value &= MASK32
    return ((value >> count) | (value << (32 - count))) & MASK32


def xorshift_decode(values: Sequence[int], width: int, seed: int) -> list:
    """Unmask a sequence of ``width``-bit integers using a 32-bit xorshift stream."""
    # Mirrors detail::data_mask::Stream: the stored tables are masked literals.
    state = seed & MASK32
    mask = (1 << width) - 1
    out = []
    for value in values:
        state ^= (state << 13) & MASK32
        state ^= state >> 17
        state ^= (state << 5) & MASK32
        state &= MASK32
        out.append((value ^ (state & mask)) & mask)
    return out


def aes_block_encrypt(key: bytes, block: bytes) -> bytes:
    """Encrypt a single 16-byte block with AES-ECB under ``key``."""
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def aes_block_decrypt(key: bytes, block: bytes) -> bytes:
    """Decrypt a single 16-byte block with AES-ECB under ``key``."""
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(block) + decryptor.finalize()


ANDROID_INITIAL = tuple(TABLES['adi/data/android_hash_data.hpp:initial_state'])
ANDROID_ROUND_CONSTANTS = tuple(TABLES['adi/data/android_hash_data.hpp:round_constants'])


def android_hash_round(state, message: int, constant: int):
    """Execute one compression round of the Android custom 256-bit hash."""
    a, b, c, d, e, f, g, h = state
    sigma_e = (_rotr32(e, 25) - _rotr32(e, 6) - _rotr32(e, 11)) & MASK32
    mixed_efg = (((e + g) & MASK32) ^ ((e + f) & MASK32) ^ g) & MASK32
    first = (h + sigma_e + mixed_efg + message + constant) & MASK32
    sigma_a = ((_rotr32(a, 2) - _rotr32(a, 13)) ^ _rotr32(a, 22)) & MASK32
    mixed_abc = ((b ^ c) + ((a ^ b) ^ ((a + c) & MASK32))) & MASK32
    second = (sigma_a ^ mixed_abc) & MASK32
    return ((first + second) & MASK32, a, b, c, (d + first) & MASK32, e, f, g)


def android_hash_schedule_word(oldest: int, fifteen: int, seven: int, two: int) -> int:
    """Expand one message-schedule word for the Android custom hash."""
    first = ((_rotr32(fifteen, 7) ^ _rotr32(fifteen, 18)) + (fifteen >> 3)) & MASK32
    second = ((_rotr32(two, 17) - _rotr32(two, 19)) ^ (two >> 10)) & MASK32
    return ((first ^ seven ^ second) - oldest) & MASK32


def android_hash_compress(initial, block: bytes):
    """Compress one 64-byte message block into the 8-word Android hash state."""
    words = [0] * 64
    for index in range(16):
        words[index] = int.from_bytes(block[index * 4:index * 4 + 4], 'big')
    for index in range(16, 64):
        words[index] = android_hash_schedule_word(
            words[index - 16], words[index - 15], words[index - 7], words[index - 2]
        )
    state = initial
    for index in range(64):
        state = android_hash_round(state, words[index], ANDROID_ROUND_CONSTANTS[index])
    return (
        (state[0] - initial[0]) & MASK32,
        (state[1] + initial[1]) & MASK32,
        (state[2] + initial[2]) & MASK32,
        (state[3] + initial[3]) & MASK32,
        (state[4] ^ initial[4]) & MASK32,
        (state[5] - initial[5]) & MASK32,
        (state[6] + initial[6]) & MASK32,
        (state[7] ^ initial[7]) & MASK32,
    )


def android_hash(message: bytes) -> bytes:
    """Compute the 32-byte Android custom digest of ``message``."""
    state = ANDROID_INITIAL
    complete = len(message) - len(message) % 64
    for offset in range(0, complete, 64):
        state = android_hash_compress(state, bytes(message[offset:offset + 64]))
    remaining = len(message) - complete
    tail = bytearray(128)
    tail[:remaining] = message[complete:]
    tail[remaining] = 0x80
    padded = 64 if remaining < 56 else 128
    bit_length = len(message) * 8
    for byte in range(8):
        tail[padded - 1 - byte] = (bit_length >> (byte * 8)) & 0xFF
    for offset in range(0, padded, 64):
        state = android_hash_compress(state, bytes(tail[offset:offset + 64]))
    digest = bytearray(32)
    for index, word in enumerate(state):
        digest[index * 4:index * 4 + 4] = word.to_bytes(4, 'big')
    return bytes(digest)


def expand_arithmetic_digest(digest: bytes) -> bytes:
    """Expand a 32-byte digest into a 64-byte secondary OTP hash input."""
    out = bytearray(64)
    size = len(digest)
    for index in range(64):
        left = (5 * index + 7) % size
        right = (5 * index * index + 9) % size
        adjusted = (digest[right] + 42) & 0xFF
        out[index] = digest[left] ^ adjusted
    return bytes(out)


COUNTER_MODULI = tuple(xorshift_decode([0xBFD6E222, 0xAB5D4239, 0x854D91DA, 0xBDB8F5EE], 32, 0x3C0D2741))


def store_counter_message(seed: bytes, counter: int) -> bytes:
    """Construct the 55-byte counter-dependent message from ``seed`` and ``counter``."""
    message = bytearray(55)
    for index, modulus in enumerate(COUNTER_MODULI):
        remainder = counter % modulus
        message[index * 2] = (remainder >> 8) & 0xFF
        message[index * 2 + 1] = remainder & 0xFF
    rolling = 0x6B532D89
    for index in range(len(seed) * 3):
        destination = (index + 7) % 55
        mixed = (((rolling ^ 0x1A) & 0xFF) + seed[(index * 2 + 1) % len(seed)]) & 0xFF
        message[destination] ^= mixed
        rolling ^= (message[destination] * 0x5D809044) & MASK32
        rolling &= MASK32
    return bytes(message)


def compute_otp_mac(hashes, device_key: bytes) -> bytes:
    """Compute a 16-byte AES-CBC-MAC OTP tag over ``hashes`` using ``device_key``."""
    if len(device_key) != 16:
        raise ValueError('device key must be 16 bytes')
    state = bytes(16)
    for digest in hashes:
        for offset in range(0, len(digest), 16):
            block = digest[offset:offset + 16]
            state = bytes(x ^ y for x, y in zip(state, block))
            state = aes_block_encrypt(device_key, state)
    return state


def derive_android_hash_material(seed: bytes, counter: int):
    """Derive the three Android OTP hash inputs from ``seed`` and ``counter``."""
    seed_hash = android_hash(seed)
    return (
        seed_hash,
        android_hash(expand_arithmetic_digest(seed_hash)),
        android_hash(store_counter_message(seed, counter)),
    )


def generate_android_otp(seed: bytes, counter: int, device_key: bytes) -> bytes:
    """Compute the 16-byte Android OTP MAC from ``seed``, ``counter``, and ``device_key``."""
    return compute_otp_mac(derive_android_hash_material(seed, counter), device_key)


def otp_envelope(payload: bytes, *, grandslam: bool, platform: int) -> bytes:
    """Wrap a 16-byte OTP MAC into its binary header envelope."""
    header = bytes([0, 0, 0, 5 if grandslam else 4, 0, 0, 0, 16])
    body = header + payload
    if grandslam:
        body = body + bytes([0, 0, 0, platform & 0xFF])
    return body


def otp_header(payload: bytes, *, grandslam: bool = False, platform: int = 4) -> str:
    """Base64-encode an OTP header envelope for ``X-...-AMD`` or ``X-...-I-MD``."""
    return base64.b64encode(otp_envelope(payload, grandslam=grandslam, platform=platform)).decode('ascii')


def machine_id_header(machine_id: bytes) -> str:
    """Base64-encode a 60-byte machine profile identifier header."""
    return base64.b64encode(machine_id).decode('ascii')


def time_counter(seconds: int) -> int:
    """Convert Unix epoch ``seconds`` into the 30-second OTP time counter."""
    if seconds < 0 or seconds // 30 > MASK32:
        raise ValueError('time is outside the supported OTP counter range')
    return (seconds // 30) & MASK32
