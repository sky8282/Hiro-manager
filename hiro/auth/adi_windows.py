"""Windows GrandSlam (208-byte) opaque state decoding, GSA hash, and OTP generation."""

from __future__ import annotations

import hashlib
import os

from .adi_core import (
    MASK32,
    aes_block_decrypt,
    compute_otp_mac,
    expand_arithmetic_digest,
    store_counter_message,
)
from .backend import recover_aes128_key
from .parameters import state as state_parameters


def rotr32(value: int, shift: int) -> int:
    """Rotate an unsigned 32-bit integer right by ``shift`` bits."""
    value &= MASK32
    return ((value >> shift) | ((value << (32 - shift)) & MASK32)) & MASK32

# Decoded from reference adi/data/tables.hpp (gsa_key_mix_positions, 192 bytes).
WINDOWS_GSA_MIX_POSITIONS: tuple[int, ...] = (
    159, 50, 19, 192, 58, 95, 24, 84, 99, 185, 34, 77, 173, 174, 154, 75,
    172, 187, 165, 88, 125, 11, 160, 92, 83, 54, 26, 143, 82, 55, 146, 149,
    162, 76, 33, 194, 93, 196, 135, 190, 0, 89, 141, 129, 87, 14, 102, 120,
    126, 204, 111, 49, 72, 189, 97, 43, 79, 96, 30, 177, 153, 63, 73, 107,
    195, 104, 27, 35, 170, 148, 37, 113, 80, 116, 51, 62, 48, 181, 142, 21,
    70, 98, 4, 41, 144, 6, 186, 108, 2, 67, 25, 46, 65, 85, 115, 179,
    47, 138, 94, 118, 64, 68, 106, 201, 182, 86, 203, 140, 22, 158, 71, 91,
    193, 105, 127, 74, 117, 133, 197, 42, 121, 52, 61, 119, 166, 151, 17, 101,
    13, 110, 23, 12, 205, 59, 169, 112, 109, 200, 152, 103, 16, 191, 175, 156,
    5, 56, 3, 180, 100, 32, 163, 199, 157, 18, 176, 1, 28, 130, 188, 161,
    122, 124, 206, 137, 171, 36, 39, 40, 132, 136, 167, 38, 15, 57, 20, 69,
    198, 183, 155, 9, 178, 184, 66, 7, 10, 168, 90, 202, 53, 150, 164, 44,
)

WINDOWS_GSA_HASH_INITIAL_STATE: tuple[int, ...] = (
    3481272343, 3862591541, 2115189746, 1788536285,
    3494272004, 2717007399, 2494983586, 3877164374,
)

WINDOWS_GSA_HASH_ROUND_CONSTANTS: tuple[int, ...] = (
    2239154206, 1202861797, 609672876, 4002092304,
    3276384831, 2225363295, 1873695851, 1290230411,
    1318321799, 435187848, 3772605670, 513012047,
    359808331, 469477922, 783322323, 1440512286,
    1870578328, 1482873088, 2648675629, 204221773,
    2424116381, 1943955722, 3871887849, 256904300,
    1139377672, 1085305857, 1162934361, 3022254776,
    387910562, 2922002383, 958232290, 4084927945,
    1799217563, 567090877, 272824026, 1558655147,
    2075973333, 2068725395, 365010466, 3163829114,
    3922629528, 2743807160, 3865223669, 4039135872,
    1568601535, 3657809638, 2753852019, 961691207,
    1012611323, 775325757, 1327416987, 2850187304,
    3497845678, 4259701451, 1163971385, 4171534492,
    1504161601, 1847534870, 401952675, 1120492996,
    1860325140, 1586561675, 2500722008, 3214278570,
)


def decode_windows_secondary(ciphertext: bytes) -> bytes:
    """Decrypt a 208-byte Windows GrandSlam secondary state block."""
    if len(ciphertext) != 208:
        raise ValueError('expected a 208-byte windows secondary state')
    params = state_parameters().secondary_cipher
    previous = params.iv
    out = bytearray(len(ciphertext))
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        plaintext = aes_block_decrypt(params.key, block)
        for index in range(16):
            value = plaintext[index] ^ previous[index] ^ params.whitening[index]
            out[offset + index] = params.output_maps[index % 4].apply(value)
        previous = block
    return bytes(out)


def mix_windows_key_state(state: bytes) -> bytes:
    """Unmix the 208-byte decoded Windows GrandSlam state before key recovery."""
    if len(state) != 208:
        raise ValueError('expected a 208-byte windows state')
    value = bytearray((byte ^ 5) for byte in state)
    feedback = (value[207] + value[147] + value[8] + value[123]) & 0xFF
    value[31] = (value[31] - feedback) & 0xFF
    for destination in WINDOWS_GSA_MIX_POSITIONS:
        current = value[destination]
        selector = feedback & 7
        if selector == 3:
            current = (current - feedback) & 0xFF
        elif selector == 5:
            current = (current + feedback) & 0xFF
        elif selector in (6, 7):
            current ^= feedback
        value[destination] = current
        feedback = ((feedback ^ current) + 0x6E) & 0xFF
    return bytes((byte ^ 5) for byte in value)


def decode_windows_final_round_key(mixed_state: bytes) -> bytes:
    """Extract the 16-byte final AES round key from a mixed 208-byte Windows state."""
    if len(mixed_state) != 208:
        raise ValueError('expected a 208-byte mixed windows state')
    mixed_key = state_parameters().mixed_key
    round_key = bytearray(16)
    for index in range(16):
        sources = mixed_key.sources[index]
        if any(source >= 208 for source in sources):
            raise ValueError('windows key source exceeds the 208-byte state')
        mapped = mixed_state[sources[1]] ^ mixed_state[sources[2]]
        round_key[index] = (
            mixed_key.offsets[index]
            ^ mixed_state[sources[0]]
            ^ mixed_key.mapped_sources.apply(mapped)
        )
    return bytes(round_key)


def decode_windows_device_key(opaque_state: bytes) -> bytes:
    """Recover the 16-byte AES-128 OTP device key from a 208-byte Windows secondary block."""
    decoded = decode_windows_secondary(opaque_state)
    mixed = mix_windows_key_state(decoded)
    return recover_aes128_key(decode_windows_final_round_key(mixed))


def windows_gsa_hash_round(state: tuple[int, ...], message: int, constant: int) -> tuple[int, ...]:
    """Run one compression round of the Windows GrandSlam custom 256-bit hash."""
    a, b, c, d, e, f, g, h = state
    sigma_a = (rotr32(a, 2) + rotr32(a, 13) - rotr32(a, 22)) & MASK32
    mixed_abc = ((a ^ b) - (a ^ c) - b - c) & MASK32
    sigma_e = ((rotr32(e, 6) - rotr32(e, 11)) & MASK32) ^ rotr32(e, 25)
    mixed_efg = ((((f + e) & MASK32) ^ e ^ g) + g) & MASK32
    first = ((h + sigma_e - mixed_efg + constant) & MASK32) ^ (message & MASK32)
    second = sigma_a ^ mixed_abc
    return (
        (first + second) & MASK32,
        a,
        b,
        c,
        (d + first) & MASK32,
        e,
        f,
        g,
    )


def windows_gsa_hash_schedule_word(
    oldest: int,
    previous_fifteen: int,
    previous_seven: int,
    previous_two: int,
) -> int:
    """Compute one message-schedule word for the Windows GrandSlam custom hash."""
    first = (
        rotr32(previous_fifteen, 7)
        - rotr32(previous_fifteen, 18)
        - ((previous_fifteen & MASK32) >> 3)
    ) & MASK32
    second = (
        (rotr32(previous_two, 17) ^ rotr32(previous_two, 19))
        + ((previous_two & MASK32) >> 10)
    ) & MASK32
    return ((first - second - previous_seven) & MASK32) ^ (oldest & MASK32)


def windows_gsa_hash_compress(initial: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """Compress a 64-byte message block into the Windows GrandSlam hash state."""
    if len(block) != 64:
        raise ValueError('windows GSA hash block must be 64 bytes')
    words = [int.from_bytes(block[index * 4:index * 4 + 4], "big") for index in range(16)]
    for index in range(16, 64):
        words.append(
            windows_gsa_hash_schedule_word(
                words[index - 16], words[index - 15], words[index - 7], words[index - 2]
            )
        )
    state = initial
    for index in range(64):
        state = windows_gsa_hash_round(state, words[index], WINDOWS_GSA_HASH_ROUND_CONSTANTS[index])
    return (
        (state[0] - initial[0]) & MASK32,
        (state[1] + initial[1]) & MASK32,
        (state[2] ^ initial[2]) & MASK32,
        (state[3] ^ initial[3]) & MASK32,
        (state[4] - initial[4]) & MASK32,
        (state[5] - initial[5]) & MASK32,
        (state[6] - initial[6]) & MASK32,
        (state[7] + initial[7]) & MASK32,
    )


def windows_gsa_hash(message: bytes) -> bytes:
    """Compute the 32-byte Windows GrandSlam custom digest over ``message``."""
    data = bytes(message)
    state = WINDOWS_GSA_HASH_INITIAL_STATE
    complete = len(data) - (len(data) % 64)
    for offset in range(0, complete, 64):
        state = windows_gsa_hash_compress(state, data[offset:offset + 64])
    remaining = len(data) - complete
    padded_size = 64 if remaining < 56 else 128
    tail = bytearray(padded_size)
    tail[:remaining] = data[complete:]
    tail[remaining] = 0x80
    bit_length = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    tail[padded_size - 8:padded_size] = bit_length.to_bytes(8, "big")
    for offset in range(0, padded_size, 64):
        state = windows_gsa_hash_compress(state, bytes(tail[offset:offset + 64]))
    out = bytearray(32)
    for index, word in enumerate(state):
        out[index * 4:index * 4 + 4] = word.to_bytes(4, "big")
    return bytes(out)


def derive_windows_hash_material(seed: bytes, counter: int) -> tuple[bytes, bytes, bytes]:
    """Derive the three Windows GrandSlam OTP hash inputs from ``seed`` and ``counter``."""
    seed_hash = windows_gsa_hash(seed)
    return (
        seed_hash,
        windows_gsa_hash(expand_arithmetic_digest(seed_hash)),
        windows_gsa_hash(store_counter_message(seed, counter)),
    )


def generate_windows_otp(seed: bytes, counter: int, device_key: bytes) -> bytes:
    """Compute the 16-byte Windows GrandSlam OTP MAC from ``seed``, ``counter``, and ``device_key``."""
    return compute_otp_mac(derive_windows_hash_material(seed, counter), device_key)


def windows_machine_guid(seed: bytes | None = None) -> str:
    """Generate a 7-segment uppercase hex Windows machine GUID matching AuthKitWin layout."""
    raw = os.urandom(28) if seed is None else hashlib.sha256(seed).digest()[:28]
    segments = [raw[offset:offset + 4].hex().upper() for offset in range(0, 28, 4)]
    return ".".join(segments)
