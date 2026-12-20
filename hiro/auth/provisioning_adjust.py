"""Generated state-adjustment transforms for provisioning hardware seed mixing."""

from __future__ import annotations

from .tables_gen import TABLES

_WORKING_BASE_SEED = bytes(TABLES['adi/provisioning/seed.cpp:working_base'])
_WORKING_BASE_MIXER = bytes(TABLES['adi/provisioning/mixer.cpp:working_base'])


def _byte(value):
    return value & 0xFF


def _cube(value):
    value &= 0xFF
    return (value * value * value) & 0xFF


def _maj(a, b, c):
    return (a & b) | (c & (a | b))


def _mux(s, t, f):
    return (s & t) | ((s ^ 0xFF) & f)


def _rotl(value, count):
    value &= 0xFF
    count &= 7
    return ((value << count) | (value >> (8 - count))) & 0xFF

def adjust_hardware_seed(state, output, parameters):
    """Apply the non-linear provisioning seed adjustment step over ``state`` and ``output``."""
    state = bytearray(state)
    initial = bytes(state)
    working = bytearray(_WORKING_BASE_SEED)
    local = bytearray(64)
    fixed = bytearray(64)
    for index in range(64):
        local[index] = parameters[64 + index] ^ 0x78
        fixed[index] = _byte(parameters[index] + 0xE9)
    result_state = {}
    result_tables = {}
    result_input = b""
    table_26_lookup = fixed[(initial[90] & 0x3F)]
    working[26] = ((initial[75] * table_26_lookup) >> 1) & 0xFF
    state[197] = ((initial[69] + initial[197]) & 0xFF)
    working[40] = (initial[231] ^ 0xF3)
    state[239] = ((initial[239] + 0xE1) & 0xFF)
    state_bits = ((initial[153] & 0x1A) | (initial[194] & 0xE4))
    local[23] = (state_bits >> 1)
    local[6] = 0x28
    table_5_lookup = working[(initial[153] & 0x3F)]
    working[5] = ((0x55 - (table_5_lookup & 0x18)) & 0xFF)
    local[5] = (((fixed[(initial[17] & 0x3F)] // 5) * 2) & 0xFF)
    shifted_constant = (((0x77 << (initial[230] & 7)) & 0xFF) ^ (0x77 >> ((-initial[230]) & 7)))
    working[11] = (shifted_constant & 0x10)
    table_22_shift = working[(initial[112] & 0x3F)]
    state[64] = ((working[(initial[103] & 0x3F)] + initial[64]) & 0xFF)
    state[11] = (initial[121] >> 1)
    working[32] = 0xE5
    working[52] = 0xFE
    table_45_lookup = working[(initial[59] & 0x3F)]
    shifted_lookup = ((((local[(initial[51] & 0x3F)] & 0x90) | 0x2A) >> ((table_22_shift & 2) | 1)) ^ ((table_22_shift << 5) & 0x40))
    local[22] = ((shifted_lookup + 0x62) & 0xFF)
    working[45] = (0x9B - ((table_45_lookup >> 1) & 0x1C)) & 0xFF
    working[53] = 0x5E
    local[12] = 0x84
    output_8_lookup = local[(initial[75] & 0x3F)]
    table_2_left = fixed[(initial[198] & 0x3F)]
    table_2_right = fixed[(initial[163] & 0x3F)]
    working[2] = (
        (((table_2_left | table_2_right) & 0xC8) | ((table_2_left & table_2_right) & 0x04) | (initial[65] & 0x33))
        + 0x7C
    ) & 0xFF
    state[81] = (((state[239] * 2) + 0xA4) & 0xFF)
    difference_right = working[(initial[83] & 0x3F)]
    working[41] = ((((state[64] ^ 0xFF) * (initial[151] ^ 0x2D)) & 0xFF) ^ 0xA1)
    state_192_shift = working[(initial[158] & 0x3F)]
    state[192] = (initial[192] ^ (((0x50 << (state_192_shift & 7)) & 0xFF) ^ (0x50 >> ((-state_192_shift) & 7))))
    combined_left = working[(initial[191] & 0x3F)]
    combined_right = fixed[(initial[175] & 0x3F)]
    state[76] = 0x42
    working[49] = 0xC3
    state[131] = ((initial[131] + (-((fixed[(initial[160] & 0x3F)] // 3) & 0x76))) & 0xFF)
    state_10_lookup = local[(initial[210] & 0x3F)]
    state[10] = ((initial[10] + ((state_10_lookup & 0xCA) + 6)) & 0xFF)
    working[22] = ((0xE6 - (((working[(initial[72] & 0x3F)] & initial[139]) & 0xA7) ^ (initial[139] & 0x85))) & 0xFF)
    lookup_difference = ((((-local[(initial[130] & 0x3F)]) + difference_right) & 0xFF) | 8)
    lookup_bias = ((0xF3 - lookup_difference) & 0xFF)
    local[14] = ((local[(initial[48] & 0x3F)] + (0xDA - (((fixed[(lookup_bias & 0x3F)] ^ 0x94) & (working[11] ^ 0xFF)) ^ 0x94))) & 0xFF)
    combined_lookups = (((combined_left ^ 0x7D) & (combined_right ^ 0x7D)) ^ 0x7D)
    folded_bits = _rotl(combined_lookups, 1)
    working[51] = (folded_bits ^ 0xC1)
    output_9_shift = local[(initial[146] & 0x3F)]
    square_lookup = working[(initial[247] & 0x3F)]
    working[32] = (working[32] ^ (((initial[203] & 0xE1) + 0xDA) & 0xFF))
    output_21_lookup = local[(initial[211] & 0x3F)]
    state_77_left = fixed[(initial[180] & 0x3F)]
    state_77_right = fixed[(initial[194] & 0x3F)]
    state_77_bits = ((initial[23] | state_77_left) & 0xB9)
    state[77] = _maj((initial[23] & state_77_left) | state_77_bits, (state_77_right * 3) & 0xFF, 0x75)
    working[57] = ((lookup_difference + 0xBA) & 0xFF)
    local[53] = initial[238]
    local[41] = _cube((fixed[(lookup_bias & 0x3F)] & 0x63))
    working[29] = ((0x9C - initial[207]) & 0xFF)
    local[49] = (((initial[115] & 0x75) ^ 0x9C) ^ (fixed[(initial[113] & 0x3F)] & 0x8A))
    table_36_mask = local[(initial[242] & 0x3F)]
    working[36] = ((fixed[(working[(initial[185] & 0x3F)] & 0x3F)] ^ 0xC5) ^ (table_36_mask & 0x7A))
    local[46] = (((((0xF6 << ((-initial[128]) & 7)) & 0xFF) ^ (0xF6 >> (initial[128] & 7))) & 0x1C) ^ 0x4B)
    local[48] = 0xD4
    table_10_lookup = working[(initial[166] & 0x3F)]
    working[10] = ((table_10_lookup & 0xF6) ^ 0xD8)
    square_input = (((local[6] ^ 0xFF) & (square_lookup ^ 0x69)) ^ 0x69)
    squared_lookup = ((square_input * square_input) & 0xFF)
    table_34_mask = working[(initial[147] & 0x3F)]
    working[34] = ((working[((squared_lookup & 0x3F) ^ 0x0B)] + ((((initial[53] ^ 0x33) & (table_34_mask ^ 0x33)) ^ 0x33) + 0xD5)) & 0xFF)
    state_163_right = local[(initial[56] & 0x3F)]
    square_adjustment = (squared_lookup ^ 0xCB)
    state[163] = (
        initial[163]
        - (((working[(initial[143] & 0x3F)] * 3) & 0x26) | (_mux(square_adjustment, local[(initial[116] & 0x3F)], state_163_right) & 0xD9))
    ) & 0xFF
    local[8] = 0x2F
    table_7_lookup = fixed[(state[76] & 0x3F)]
    working[7] = ((0xA8 - _maj(working[51], table_7_lookup, 0x18)) & 0xFF)
    working[2] = ((lookup_bias | 0xC3) // 5)
    working[23] = 0x1A
    output_0_lookup = fixed[(initial[130] & 0x3F)]
    table_11_left = local[(initial[32] & 0x3F)]
    table_11_right = fixed[(state[10] & 0x3F)]
    working[11] = initial[237] & _maj(table_11_left, table_11_right, 0xDE)
    state[32] = ((initial[32] + (-(((initial[111] // 5) & (folded_bits ^ 0x3E)) | (working[51] & 0x19)))) & 0xFF)
    output_delta = ((initial[180] & 0xC3) | 0x10)
    adjustments = [
        (0xE7 - (((output_0_lookup & 0x88) | 0x17) * ((output_0_lookup & 0x88) | 0x17))) & 0xFF,
        0x78, 0xDD, 0x6F, 0x79, 0xB2,
        (0xB3 - lookup_difference) & 0xFF,
        0x88,
        ((shifted_constant & 0x92) + (0x1D - _maj((output_8_lookup + 0xCF) & 0xFF, output_delta, 0x2D))) & 0xFF,
        ((fixed[(initial[127] & 0x3F)] << ((output_9_shift + 6) & 7)) & 0xFF) ^ (fixed[(initial[127] & 0x3F)] >> ((2 - output_9_shift) & 7)),
        0xA7, square_adjustment, 0x3F, 0x41, 0xB9, 6, 0xE0, 0xBB, working[51], 0xB1, 0x63,
        (fixed[(initial[187] & 0x3F)] + ((output_21_lookup & 0x61) + 0xC8)) & 0xFF,
        0xC3, 0x3B, 0x7D,
        (shifted_lookup + 0x62) & 0xFF,
        0xC3, 0xD3, 0xA5, 0x93, 0x94, 0xDE,
    ]
    for index in range(len(adjustments)):
        slot = index % len(output)
        output[slot] = (output[slot] + adjustments[index]) & 0xFF
    for index in range(64):
        slot = index % len(output)
        output[slot] ^= working[index] ^ local[index]
    return initial, state, working, local, fixed, result_state, result_tables, result_input

def adjust_hardware_mixer(state, output, parameters):
    """Apply the non-linear provisioning mixer adjustment step over ``state`` and ``output``."""
    state = bytearray(state)
    initial = bytes(state)
    working = bytearray(_WORKING_BASE_MIXER)
    local = bytearray(64)
    fixed = bytearray(64)
    for index in range(64):
        local[index] = parameters[64 + index] ^ 0x7D
        fixed[index] = _byte(parameters[index] + 0xBA)
    result_state = {}
    result_tables = {}
    result_input = b""
    working[26] = (initial[54] ^ 0x73)
    working[40] = 0xFA
    local[25] = 0x4B
    local[47] = (((0x13 - (local[(initial[144] & 0x3F)] & 0xEE)) & 0xFF) ^ 0xCA)
    local[58] = ((0xE8 - initial[97]) & 0xFF)
    state[227] = initial[63]
    local[26] = ((0xB1 - ((initial[148] + 0x6B) & 0xED)) & 0xFF)
    state[34] = ((working[(initial[28] & 0x3F)] + (initial[34] + 0x4B)) & 0xFF)
    local[8] = ((fixed[(initial[41] & 0x3F)] & 0x12) ^ 0x12)
    rotation_source = fixed[(initial[191] & 0x3F)]
    table_2_left = working[(initial[103] & 0x3F)]
    table_2_right = working[(initial[24] & 0x3F)]
    working[2] = _maj((initial[80] * table_2_left) & 0xFF, (table_2_right * 0x9A) & 0xFF, 0x76)
    state[199] = ((initial[199] + ((-(initial[178] & 0xA5)) + (-((initial[114] * 3) & 0x5A)))) & 0xFF)
    working[38] = ((fixed[(initial[29] & 0x3F)] + 0x41) & 0xFF)
    state[95] = ((initial[95] + (-local[(initial[5] & 0x3F)])) & 0xFF)
    working[15] = (((working[(initial[52] & 0x3F)] * 2) + (0xEB - _cube(initial[54]))) & 0xFF)
    working[10] = ((initial[148] + 0xCD) & 0xFF)
    working[50] = 0x42
    table_11_lookup = working[(initial[184] & 0x3F)]
    table_11_shift = working[(initial[65] & 0x3F)]
    local[14] = ((((local[58] | 0x92) * (local[58] | 0x92)) + 0x26) & 0xFF)
    local[28] = ((((-initial[51]) + (initial[158] & local[(initial[37] & 0x3F)])) & 0xFF) ^ 0xAD)
    local[11] = ((((table_11_lookup & 0x81) << ((table_11_shift & 4) ^ 5)) & 0xFF) ^ ((table_11_lookup & 0x81) >> ((table_11_shift & 4) | 3)))
    output_2_shift = working[(initial[109] & 0x3F)]
    majority_left = fixed[(initial[245] & 0x3F)]
    majority_right = fixed[(initial[45] & 0x3F)]
    local[62] = ((initial[69] & 0x10) ^ (((initial[112] << 1) & 0x6C) ^ 0x6B))
    rotated_bits = (((initial[162] & _rotl(rotation_source, 7)) | ((initial[162] | ((rotation_source >> 1) ^ 0x64)) & 0x18)) ^ 0x63)
    working[42] = 0x96
    state[24] = (((fixed[(rotated_bits & 0x3F)] & 0x32) ^ 0x6D) ^ (local[(initial[24] & 0x3F)] & 0x47))
    state_95_bits = ((((initial[95] & 0x16) ^ 0x31) + 0x63) & 0xFF)
    working[3] = ((state_95_bits & 0x8A) | 0x64)
    combined_left = local[(initial[74] & 0x3F)]
    cubed_bits = _cube((((initial[200] ^ 0x7F) & (state_95_bits ^ 0xFF)) ^ 0xFF))
    combined_right = local[((0x16 - cubed_bits) & 0x3F)]
    local[40] = ((_cube(((initial[245] & 0x18) | 0x63)) + 0xAE) & 0xFF)
    state[174] = (((-fixed[(working[(initial[92] & 0x3F)] & 0x3F)]) + ((-fixed[(initial[6] & 0x3F)]) + initial[174])) & 0xFF)
    state_103_lookup = working[(initial[59] & 0x3F)]
    majority_bits = _maj(majority_left, majority_right, state_95_bits)
    table_bits = (((local[26] ^ 0x99) & (majority_bits ^ 0x99)) ^ 0x27)
    selected_bits = (((state_103_lookup ^ 0x2C) & (table_bits ^ 0x2C)) ^ 0x2C)
    shift_source = (initial[21] | fixed[(state[34] & 0x3F)])
    state[103] = (initial[103] ^ (((selected_bits << (shift_source & 7)) & 0xFF) ^ (selected_bits >> ((-shift_source) & 7))))
    working[60] = 0x9B
    state_23_bits = ((initial[45] & 0xF4) ^ ((fixed[(initial[173] & 0x3F)] // 3) & 9))
    state[23] = (state_23_bits ^ 2)
    shifted_lookup = (((fixed[8] << ((-initial[120]) & 7)) & 0xFF) ^ (fixed[8] >> (initial[120] & 7)))
    scaled_bits = ((((rotated_bits * 3) & 0x3D) + rotated_bits) & 0xFF)
    state[235] = initial[235] ^ _maj(scaled_bits, shifted_lookup, 0xDE)
    working[15] = ((working[15] + 0x32) & 0xFF)
    working[53] = ((((working[38] & 0x1C) ^ 0x1C) | (((0 - cubed_bits) + 0x96) & working[38])) ^ 0x13)
    state[126] = (initial[126] ^ (((local[(initial[74] & 0x3F)] * 3) + 0xB1) & 0xFF))
    state[224] = 0xEE
    state[253] = initial[146]
    table_36_left = local[(state[235] & 0x3F)]
    state[10] = ((initial[10] + 0x7D) & 0xFF)
    working[36] = (((initial[99] * 2) & 0xFF) ^ (((table_36_left & 0x0F) ^ 0xE1) ^ (working[(initial[111] & 0x3F)] & 0xF0)))
    output_30_left = working[(initial[9] & 0x3F)]
    output_30_right = local[(initial[168] & 0x3F)]
    combined_lookups = (((combined_left ^ 0x2D) & (combined_right ^ 0x2D)) ^ 0x2C)
    lookup_index = ((combined_lookups >> 1) ^ 6)
    working[13] = 0x0A
    table_2_mask = local[(initial[53] & 0x3F)]
    table_2_bits = (fixed[(initial[105] & 0x3F)] | 0x48)
    working[2] = (((table_2_bits ^ 0xE8) & (table_2_mask ^ 0x17)) ^ 0xE8)
    product = ((local[(initial[22] & 0x3F)] * fixed[(initial[165] & 0x3F)]) & 0xFF)
    working[55] = ((product * product) & 0xFF)
    output_7_lookup = fixed[(working[(initial[62] & 0x3F)] & 0x3F)]
    state[252] = (initial[252] ^ 0x5C)
    working[51] = (((initial[210] | (local[58] + local[((output_7_lookup // 5) ^ 0x34)])) + 0xFA) & 0xFF)
    state[33] = ((initial[33] + (-((working[(initial[249] & 0x3F)] * 0xA1) >> 1))) & 0xFF)
    local[27] = (((initial[217] * initial[217]) + 0xDC) & 0xFF)
    state[172] = ((initial[172] ^ 0xD5) ^ (initial[40] & 0x51))
    working[56] = ((((((initial[106] & lookup_index) ^ 0x83) ^ ((initial[22] & lookup_index) & 0x24)) ^ (initial[106] & 0x18)) ^ (initial[22] & 0x24)) ^ (lookup_index & 0x8B))
    table_32_lookup = fixed[(initial[181] & 0x3F)]
    working[32] = (((((local[(initial[130] & 0x3F)] & 0x32) | (fixed[(initial[213] & 0x3F)] & 0xCD)) & (((local[8] ^ 0xBA) & (table_32_lookup ^ 0xBA)) ^ 0xBA)) + 0xE8) & 0xFF)
    local[1] = (local[(initial[35] & 0x3F)] ^ 0x3C)
    adjustments = [
        lookup_index ^ 0xE7,
        0x46,
        ((((fixed[(initial[254] & 0x3F)] * 3) & 0xFF) << (output_2_shift & 7)) & 0xFF) ^ (((fixed[(initial[254] & 0x3F)] * 3) & 0xFF) >> ((-output_2_shift) & 7)),
        0xFA, 0x0F, 0x2C, 0x0C,
        (output_7_lookup // 5) ^ 0x74,
        0x26,
        (fixed[(initial[136] & 0x3F)] + 0x25) & 0xFF,
        0xBC, 0x6B, 0x48, state_95_bits, 0x48, 0xA1, 0xD0, scaled_bits,
        ((working[(initial[165] & 0x3F)] << 1) & 0xA0) ^ (local[(initial[85] & 0x3F)] & 0x5E),
        0x3A, table_bits, 0x7B, 0x6B,
        (0x96 - cubed_bits) & 0xFF,
        0xEE, 0x42, 0x77, initial[105], 0xFA, 2,
        ((output_30_left & output_30_right) & 0x80) | ((output_30_left | output_30_right) & 0x56),
        0x67,
    ]
    for index in range(len(adjustments)):
        slot = index % len(output)
        output[slot] = (output[slot] + adjustments[index]) & 0xFF
    for index in range(64):
        slot = index % len(output)
        output[slot] ^= working[index] ^ local[index]
    return initial, state, working, local, fixed, result_state, result_tables, result_input
