"""File-key derivation from the reference implementation.

Every routine here mirrors the reference C++ line by line. The non-linear
mutation is written as a flat sequence of statements on purpose: the order of
the assignments is part of the algorithm, because later expressions read the
partially updated state and table copies.
"""

from __future__ import annotations

import hashlib

from .tables_gen import TABLES

def _table(name: str) -> tuple[int, ...]:
    return TABLES['adi/data/tables.hpp:' + name]


FILE_KEY_FIXED_TABLE = _table('file_key_fixed_table')
FILE_KEY_INITIAL_TABLES = _table('file_key_initial_tables')
FILE_KEY_PREPARATION_BASE = _table('file_key_preparation_base')
FILE_KEY_INPUT_TO_HASH_MASK = _table('file_key_input_to_hash_mask')
FILE_KEY_REDUCTION_TO_HASH_MASK = _table('file_key_reduction_to_hash_mask')

STATE_SIZE = 319
TABLE_SIZE = 128


def _byte(value: int) -> int:
    return value & 0xFF


def _cube(value: int) -> int:
    return (value * value * value) & 0xFF


def _rotl8(value: int, shift: int) -> int:
    value &= 0xFF
    return ((value << (shift & 7)) | (value >> ((8 - shift) & 7))) & 0xFF


def _xor_shifts(value: int, left: int, right: int) -> int:
    return (((value & 0xFFFFFFFF) << left) ^ ((value & 0xFFFFFFFF) >> right)) & 0xFF


def _wrapped(step: int, offset: int, size: int) -> int:
    """Index arithmetic that matches the reference's unsigned wrap-around."""
    return ((step - offset) & 0xFFFFFFFF) % size


def prepare_file_key_buffer(hardware_digest: bytes, prefix: bytes,
                            binding_word: int | None = None) -> bytearray:
    """Initialize the 255-byte file-key preparation buffer with ``hardware_digest`` and ``prefix``."""
    if len(hardware_digest) != 20:
        raise ValueError('hardware digest must be 20 bytes')
    if len(prefix) > 227:
        raise ValueError('file-key prefix exceeds the prepared buffer capacity')
    prepared = bytearray(FILE_KEY_PREPARATION_BASE)
    for index, value in enumerate(hardware_digest):
        prepared[index] ^= value
    for index, value in enumerate(prefix):
        prepared[20 + index] ^= value
    if binding_word is not None:
        binding = (binding_word * 0x01000193 + 0x5FD5F5E1) & 0xFFFFFFFF
        for index in range(4):
            prepared[index] ^= (binding >> (24 - 8 * index)) & 0xFF
    return prepared


def prepare_file_key_input(hardware_digest: bytes, prefix: bytes,
                           binding_word: int | None = None) -> bytes:
    """Return the truncated file-key diffusion input slice for ``hardware_digest`` and ``prefix``."""
    prepared = prepare_file_key_buffer(hardware_digest, prefix, binding_word)
    return bytes(prepared[: 28 + len(prefix)])


def assemble_file_key_md5_message(hardware_digest: bytes, prefix: bytes,
                                  reduced: bytes,
                                  binding_word: int | None = None) -> bytes:
    """Assemble the 255-byte masked MD5 message used to derive the bound file key."""
    message = prepare_file_key_buffer(hardware_digest, prefix, binding_word)
    for index in range(len(message)):
        message[index] ^= FILE_KEY_INPUT_TO_HASH_MASK[index % 16]
    for index in range(16):
        message[index] = reduced[index] ^ FILE_KEY_REDUCTION_TO_HASH_MASK[index]
    return bytes(message)


def mix_file_key_state(state: bytearray, steps: int = 1276) -> bytearray:
    """Run ``steps`` diffusion passes in-place over the 319-byte file-key state."""
    if steps > 4 * STATE_SIZE:
        raise ValueError('file-key diffusion step count exceeds four passes')
    for step in range(steps):
        slot = step % STATE_SIZE
        first = state[slot] ^ _rotl8(state[_wrapped(step, 13, STATE_SIZE)], 3)
        second = _rotl8(state[_wrapped(step, 57, STATE_SIZE)], 5)
        third = _rotl8(state[_wrapped(step, 155, STATE_SIZE)], 7)
        state[slot] = _byte(first + second - third)
    return state


def diffuse_file_key_input(data: bytes) -> bytearray:
    """Tile ``data`` into a 319-byte state buffer and diffuse it."""
    if not data:
        raise ValueError('file-key diffusion needs a nonempty input')
    size = len(data)
    state = bytearray(data[index % size] for index in range(STATE_SIZE))
    return mix_file_key_state(state)


def fold_file_key_bytes(data: bytearray, values) -> None:
    """XOR-fold ``values`` cyclically into ``data`` in-place."""
    if not data:
        raise ValueError('file-key folding needs a nonempty input')
    size = len(data)
    for index, value in enumerate(values):
        data[index % size] ^= value


def mix_file_key_input(data: bytearray, steps: int = 256) -> None:
    """Apply ``steps`` rotated XOR feedback passes over ``data`` in-place."""
    size = len(data)
    if not size or size > 0xFFFFFFFF or steps > 256:
        raise ValueError('invalid file-key input size or mixing step count')
    for step in range(steps):
        slot = step % size
        first = _rotl8(data[_wrapped(step, 7, size)], 1)
        second = _rotl8(data[_wrapped(step, 37, size)], 6)
        third = _rotl8(data[_wrapped(step, 177, size)], 5)
        data[slot] ^= first ^ second ^ third


def _reduction_input(bias) -> bytearray:
    out = bytearray(16)
    out[0] = _byte(bias[7] + bias[6] + 0x97)
    out[1] = 0x27
    out[2] = _byte((_rotl8(bias[12], 6) ^ 0x61) + 0x87)
    out[3] = _byte(bias[5] + bias[8] + 0xA9)
    out[4] = 0xD5
    out[5] = 0x0F
    out[6] = _byte((bias[1] ^ 0x70) + 0xB9)
    out[7] = _byte((bias[2] ^ 0xDA) + 0x47)
    out[8] = _byte(bias[11] + 3)
    out[9] = 0x25
    out[10] = _byte(-bias[3] + 0x0E)
    out[11] = 0x23
    out[12] = _byte(-bias[0] + 0xEB)
    out[13] = _byte(bias[4] + (bias[10] ^ 0x34) + 0x0B)
    out[14] = 0x93
    out[15] = _byte((bias[9] ^ 0x24) + 0xCD)
    return out


def mutate_file_key_state(initial, tables) -> tuple[bytearray, list[int], bytearray]:
    """Non-linear mutation; statement order is significant."""
    if len(initial) != STATE_SIZE or len(tables) != TABLE_SIZE:
        raise ValueError('file-key mutation needs a 319-byte state and 128-byte tables')
    st = bytearray(initial)
    src = list(tables)
    out = list(tables)

    state_94_lookup = out[initial[40] & 0x3F]
    state_94_mask = out[64 + (initial[52] & 0x3F)]
    selected_bits = _byte(((state_94_lookup ^ 0x73) & 0x75) | ((src[33] ^ 0x73) & 0x8A))
    st[94] = _byte(initial[94] - (
        ((selected_bits ^ 0x73) &
         (((src[36] ^ 0x73) & 0x20) | (state_94_mask & src[36]))) |
        (((selected_bits ^ 0xF3) | ((src[36] ^ 0x73) & 0x20) |
          (state_94_mask & src[36])) & 0x2B)))
    st[64] = _byte(initial[64] ^ (FILE_KEY_FIXED_TABLE[initial[85] & 0x3F] & 0x0A) ^ 0x22)
    bias_2_lookup = out[initial[157] & 0x3F]
    bias_6_lookup = out[initial[104] & 0x3F]
    out[8] = 0xFC
    st[175] = _byte(initial[175] - initial[52])
    bias_1_lookup = out[64 + (initial[44] & 0x3F)]
    st[100] = _byte(initial[100] - 3)
    out[67] = _byte(out[initial[17] & 0x3F] + src[67])
    st[101] = _byte(initial[101] - (
        _byte((((src[96] ^ 0x73) & 0x8C) |
               ((FILE_KEY_FIXED_TABLE[initial[57] & 0x3F] ^ 0x73) & 0x73)) ^ 0x30) // 3))
    state_249_lookup = FILE_KEY_FIXED_TABLE[initial[217] & 0x3F]
    st[249] = _byte(initial[249] - (
        (initial[7] >> 1) | ((state_249_lookup & 0x36) ^ 6) |
        (src[79] & ((state_249_lookup ^ 0x73) | 0x36))))
    st[30] = _byte(initial[30] ^ 0x58)
    st[215] = _cube(_byte((out[initial[241] & 0x3F] & 0xC8) | (src[64] & 0x37)))
    cubed_bits = _cube(_byte((initial[21] & initial[109]) |
                             ((initial[21] | initial[109]) & 0x73)))
    out[127] = _byte(out[(-cubed_bits) & 0x3F])
    table_62_lookup = out[initial[13] & 0x3F]
    out[62] = _byte(_xor_shifts((table_62_lookup & 0x2C),
                                (_cube(initial[146]) & 7),
                                ((-_cube(initial[146])) & 7)))
    table_11_shift = out[64 + (initial[220] & 0x3F)]
    majority_bits = _byte((src[74] & initial[131]) |
                          (src[81] & (src[74] | initial[131])))
    out[11] = _byte(src[11] + _xor_shifts(majority_bits,
                                           (-table_11_shift) & 7, table_11_shift & 7))
    state_67_shift = out[64 + (initial[27] & 0x3F)]
    st[67] = _byte(initial[67] - _xor_shifts(
        (initial[10] >> 1),
        ((-(state_67_shift * state_67_shift)) & 7),
        (_byte(state_67_shift * state_67_shift) & 7)))
    st[195] = _byte(initial[195] +
                    ((FILE_KEY_FIXED_TABLE[initial[136] & 0x3F] & 0xAC) ^ 0x16))
    bias_4_lookup = out[initial[182] & 0x3F]
    table_104_left = out[initial[196] & 0x3F]
    table_104_right = out[64 + (initial[21] & 0x3F)]
    out[104] = _byte(src[104] + out[64 + (initial[127] & 0x3F)] -
                     ((table_104_right & table_104_left) |
                      (((table_104_right ^ 0x32) | (table_104_left ^ 0x32)) & 0x49)))
    out[50] = _byte(
        ((((initial[140] + 0x40) &
           ((out[64 + (initial[65] & 0x3F)] & 2) ^ 0x24)) ^ 0x22) + 0x51) ^ 0x73)
    st[151] = 0
    out[2] = _byte(_byte((initial[134] & 0x89) | 0x74) // 5)
    out[11] = _byte(out[11] +
                    ((((out[initial[39] & 0x3F] ^ 0x40) + 0x32) & 0x32) |
                     (_byte((src[20] * 0xAB) >> 9) & 0x4D)))
    st[237] = _byte(initial[237] + (FILE_KEY_FIXED_TABLE[initial[201] & 0x3F] ^ 0xB8))
    table_16_lookup = out[(bias_4_lookup + 0x4D) & 0x3F]
    bias_0_lookup = out[64 + (initial[120] & 0x3F)]
    out[16] = _byte(src[16] +
                    (((initial[208] + 0x2B) & (out[8] ^ 0xFF)) |
                     (out[8] & (table_16_lookup >> 1))))
    table_75_lookup = out[64 + (initial[162] & 0x3F)]
    out[75] = _byte(src[75] ^ (
        _byte((table_75_lookup & 0x7E) |
              ((src[4] ^ 1) & ((table_75_lookup ^ 0x73) | 0x7E))) >> 1))
    out[37] = _byte((out[initial[65] & 0x3F] + 0x31) ^ src[37] ^ 0x12)
    out[117] = _byte(-initial[103] + src[117])
    st[227] = _byte(initial[227] + (0xFE * out[64 + (initial[173] & 0x3F)]))
    scaled_lookup = _byte((((FILE_KEY_FIXED_TABLE[initial[56] & 0x3F] ^ 0xA1) * 0xAB) & 0xFE00) >> 9)
    out[64] = _byte(out[64 + (scaled_lookup & 0x3F)] ^ src[64])
    out[31] = _byte(src[31] + (-(initial[26] * initial[26])))
    table_39_lookup = out[initial[136] & 0x3F]
    table_39_bits = _byte((table_39_lookup & src[66]) |
                          (src[59] & (table_39_lookup | src[66])))
    out[39] = _byte(((src[55] >> 1) & table_39_bits) |
                    (((_byte(src[55] ^ 0x73) >> 1) & 0x3D) ^ 0x39) |
                    (table_39_bits & 0xBD))
    shifted_bits = _byte((initial[92] & (src[103] ^ 0xFF)) | (src[103] & 0x8A))
    out[76] = _byte(src[76] - _xor_shifts(shifted_bits,
                                          ((initial[155] // 5) & 7),
                                          ((-(initial[155] // 5)) & 7)))
    out[26] = _byte(src[26] ^ 0xFD)
    out[24] = _byte(src[24] + (0xD3 * src[47] * src[47]))
    bias_11_lookup = out[initial[116] & 0x3F]
    st[96] = _byte((0xFE * out[64 + (initial[85] & 0x3F)]) - 1)
    state_39_bits = _byte((initial[39] >> 1) & 0x33)
    out[54] = _byte(src[54] ^ (
        out[(state_39_bits + 0x26) & 0x3F] &
        (FILE_KEY_FIXED_TABLE[initial[33] & 0x3F] ^ 0x47)))
    table_52_left = out[64 + (initial[239] & 0x3F)]
    bias_9_lookup = out[64 + (initial[105] & 0x3F)]
    table_122_bits = _byte((src[20] & (src[35] ^ 0x7F)) |
                           ((initial[221] + 0x80) & src[35]))
    out[122] = _byte((((initial[142] & 0x80) | (table_122_bits & 0x7F)) -
                      ((table_122_bits * 2) & 0xE6) + 0x73) ^ 0x73)
    st[44] = _byte(initial[44] ^ ((out[initial[171] & 0x3F] // 5) + initial[24]))
    out[104] = _byte((((initial[137] >> 1) & 0x5F) |
                      ((src[10] ^ 0x73) & 0x20)) ^ out[104] ^ 0x20)
    out[25] = _byte(src[25] ^ (_byte((st[67] & 0x4F) ^ 0x20) * 3))
    out[51] = 0xB5
    out[100] = _byte(src[100] ^ 0xBD)
    st[188] = _byte(((((out[initial[37] & 0x3F] ^ 0x73) & 0x5E) |
                     ((src[81] ^ 0x73) & 0xA1)) ^ 0x7D) + initial[188])
    table_38_lookup = FILE_KEY_FIXED_TABLE[initial[193] & 0x3F]
    out[38] = _byte(src[38] - (((table_38_lookup ^ 0x47) & initial[61]) |
                               (src[84] & ((table_38_lookup ^ 0x47) | initial[61]))))
    table_52_right = out[initial[159] & 0x3F]
    out[52] = _byte((((((table_52_left | initial[148]) & 6) ^ 6) &
                      (table_52_right ^ 0x71)) |
                     ((table_52_left | initial[148]) & 2) |
                     ((table_52_right ^ 0x73) & 0x11)) ^ src[52] ^ 0x31)
    state_39_bias = _byte(state_39_bits + 0x66)
    table_28_bits = _byte((src[97] & initial[116]) |
                          (src[30] & (src[97] | initial[116])))
    shifted_bias = _byte(state_39_bias >> 1)
    out[28] = _byte((shifted_bias & table_28_bits) |
                    (out[2] & (table_28_bits | shifted_bias)))
    table_35_lookup = out[64 + (initial[41] & 0x3F)]
    bias_12_lookup = out[64 + (st[188] & 0x3F)]
    table_35_bits = _byte((table_35_lookup & initial[247]) |
                          (src[96] & (table_35_lookup | initial[247])))
    shifted_table = _byte(_xor_shifts(src[111], (initial[4] & 7), ((-initial[4]) & 7)))
    out[35] = _byte(src[35] + ((table_35_bits & shifted_table) |
                               (out[62] & shifted_table) |
                               (table_35_bits & out[62])))
    square_input = _byte((src[53] & (src[123] ^ 0xFF)) | (src[123] & 0x23))
    out[20] = _byte(square_input * square_input)
    out[42] = _byte(src[42] + src[3] - ((src[125] & 0x25) ^ 0x0A))

    bias_bits = _byte((bias_0_lookup & src[81]) |
                      (src[73] & (bias_0_lookup | src[81])))
    shifted_constant = _xor_shifts(0x37, src[3] & 7, (-src[3]) & 7)
    reduced = _reduction_input((
        _byte((bias_bits & src[117]) |
              (((bias_bits ^ 0x30) | (src[117] ^ 0x30)) & 0x4F)),
        _byte(bias_1_lookup // 5),
        _byte(((initial[125] & 0xC9) | 2) ^ ((bias_2_lookup ^ 0xFF) - 2)),
        _byte(cubed_bits + 0x80),
        _byte(bias_4_lookup + 0x1A),
        _byte(scaled_lookup + 0x6F),
        _byte((((src[68] & 0x9F) ^ 0x3E) & (bias_6_lookup * bias_6_lookup)) ^ 0x4B),
        _byte((shifted_constant & 0x2D) | ((shifted_constant | 0x2D) & src[82])),
        state_39_bias,
        _byte(((bias_9_lookup ^ 0x73) & 0x20) |
              (((table_52_left | initial[148]) ^ 0x14) & 0xC6)),
        _byte(FILE_KEY_FIXED_TABLE[initial[239] & 0x3F] ^ 0x73),
        _byte(_byte((initial[69] & 0x55) ^ 0x22) * (bias_11_lookup ^ 0xFF)),
        _byte(bias_12_lookup ^ 0x73),
    ))
    return st, out, reduced


def derive_file_key_digest(hardware_digest: bytes, prefix: bytes,
                           binding_word: int | None = None) -> bytes:
    """Derive the 16-byte bound state-file first-stage MD5 digest."""
    prepared = prepare_file_key_input(hardware_digest, prefix, binding_word)
    state, tables, reduced = mutate_file_key_state(
        diffuse_file_key_input(prepared), FILE_KEY_INITIAL_TABLES)
    fold_file_key_bytes(reduced, tables[:64])
    fold_file_key_bytes(reduced, tables[64:])
    fold_file_key_bytes(reduced, state)
    mix_file_key_input(reduced)
    message = assemble_file_key_md5_message(hardware_digest, prefix, bytes(reduced),
                                            binding_word)
    return hashlib.md5(message).digest()