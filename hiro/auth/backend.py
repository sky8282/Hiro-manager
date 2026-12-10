"""Software AES-128 block, key-schedule, and round-key recovery primitives."""

from __future__ import annotations

MASK8 = 0xFF


def aes_multiply(left: int, right: int) -> int:
    """Multiply two bytes in the AES Galois field GF(2^8)."""
    result = 0
    left &= MASK8
    right &= MASK8
    while right:
        if right & 1:
            result ^= left
        high_bit = left & 0x80
        left = (left << 1) & MASK8
        if high_bit:
            left ^= 0x1B
        right >>= 1
    return result & MASK8


def invert_aes_field_byte(value: int) -> int:
    """Compute the multiplicative inverse of ``value`` in GF(2^8), mapping 0 to 0."""
    value &= MASK8
    inverse = 0 if value == 0 else 1
    power = value
    exponent = 254
    while exponent:
        if exponent & 1:
            inverse = aes_multiply(inverse, power)
        power = aes_multiply(power, power)
        exponent >>= 1
    return inverse


def aes_substitute(value: int) -> int:
    """Apply the AES SubBytes affine S-box transformation to one byte."""
    inverse = invert_aes_field_byte(value)
    result = (inverse ^ 0x63) & MASK8
    for rotation in range(1, 5):
        rotated = ((inverse << rotation) | (inverse >> (8 - rotation))) & MASK8
        result ^= rotated
    return result & MASK8


AES_SBOX = tuple(aes_substitute(index) for index in range(256))

ROUND_CONSTANTS = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def expand_aes128_key(key: bytes):
    """Expand a 16-byte AES-128 key into its 11 round-key byte lists."""
    if len(key) != 16:
        raise ValueError('AES-128 key must be 16 bytes')
    schedule = [list(key)]
    round_constant = 1
    for _ in range(1, 11):
        previous = schedule[-1]
        transformed = (
            (AES_SBOX[previous[13]] ^ round_constant) & MASK8,
            AES_SBOX[previous[14]],
            AES_SBOX[previous[15]],
            AES_SBOX[previous[12]],
        )
        current: list[int] = []
        for index in range(16):
            word = transformed[index] if index < 4 else current[index - 4]
            current.append(previous[index] ^ word)
        schedule.append(current)
        round_constant = aes_multiply(round_constant, 2)
    return schedule


def add_round_key(state, key):
    """XOR a 16-byte AES state list with one 16-byte round key."""
    return [byte ^ key[index] for index, byte in enumerate(state)]


def _sub_bytes(state):
    return [AES_SBOX[byte] for byte in state]


def _shift_rows(state):
    out = list(state)
    for row in range(4):
        for column in range(4):
            out[row + 4 * column] = state[row + 4 * ((column + row) % 4)]
    return out


def _mix_columns(state):
    out = list(state)
    for column in range(4):
        base = 4 * column
        a = state[base:base + 4]
        out[base + 0] = aes_multiply(a[0], 2) ^ aes_multiply(a[1], 3) ^ a[2] ^ a[3]
        out[base + 1] = a[0] ^ aes_multiply(a[1], 2) ^ aes_multiply(a[2], 3) ^ a[3]
        out[base + 2] = a[0] ^ a[1] ^ aes_multiply(a[2], 2) ^ aes_multiply(a[3], 3)
        out[base + 3] = aes_multiply(a[0], 3) ^ a[1] ^ a[2] ^ aes_multiply(a[3], 2)
    return out


def recover_aes128_key(current: bytes) -> bytes:
    """Invert the AES-128 key schedule from the final round key back to the base key."""
    # Inverse key schedule: the ten round-key blocks do not reveal the key by
    # inversion alone, so each round is undone back to the original block.
    if len(current) != 16:
        raise ValueError('round key must be 16 bytes')
    current = bytes(current)
    for round_index in range(len(ROUND_CONSTANTS), 0, -1):
        previous = bytearray(16)
        for byte in range(4, 16):
            previous[byte] = current[byte] ^ current[byte - 4]
        transformed = (
            (AES_SBOX[previous[13]] ^ ROUND_CONSTANTS[round_index - 1]) & MASK8,
            AES_SBOX[previous[14]],
            AES_SBOX[previous[15]],
            AES_SBOX[previous[12]],
        )
        for byte in range(4):
            previous[byte] = current[byte] ^ transformed[byte]
        current = bytes(previous)
    return current
