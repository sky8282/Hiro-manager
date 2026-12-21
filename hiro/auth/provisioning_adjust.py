"""Generated state-adjustment transforms for provisioning hardware seed mixing."""

from __future__ import annotations

from .tables_gen import TABLES

_WORKING_BASE_SEED = bytes(TABLES['adi/provisioning/seed.cpp:working_base'])
_WORKING_BASE_MIXER = bytes(TABLES['adi/provisioning/mixer.cpp:working_base'])


def _byte(value):
    return value & 0xFF


def _word(value):
    return value & 0xFFFFFFFF


def _cube(value):
    value &= 0xFF
    return (value * value * value) & 0xFF


def _xor_shifts(value, left, right):
    return ((value << left) ^ (value >> right)) & 0xFF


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
    table_26_lookup = fixed[initial[90] & 0x3F]
    working[26] = _byte(_byte((_byte((_word(initial[75]) * table_26_lookup) >> 1) - ((_word(initial[75]) * table_26_lookup) & 0xF2) + 0x79) ^ 0x79))
    state[197] = _byte(_byte(initial[69] + initial[197]))
    working[40] = _byte(_byte(initial[231] ^ 0xF3))
    state[239] = _byte(_byte(initial[239] + 0xE1))
    state_bits = _byte((initial[153] & 0x1A) | (initial[194] & 0xE4))
    local[23] = _byte(_byte(((_word(state_bits) >> 1) - (state_bits & 0xF0) + 0x78) ^ 0x78))
    local[6] = _byte(0x28)
    table_5_lookup = working[initial[153] & 0x3F]
    working[5] = _byte(_byte((0x77 + ((table_5_lookup & 0x18) ^ 0xDE) - (((2 * 0x77) + (0xFE * ((table_5_lookup & 0x18) ^ 0x22))) & 0xF2) + 0x79) ^ 0x79))
    local[5] = _byte(_byte(2 * (fixed[initial[17] & 0x3F] // 5)))
    shifted_constant = _byte(_xor_shifts(0x77, (initial[230] & 7), ((0 - initial[230]) & 7)))
    output_mask = _byte(shifted_constant & 0x92)
    working[11] = _byte(_byte(shifted_constant & 0x10))
    table_22_lookup = local[initial[51] & 0x3F]
    table_22_shift = working[initial[112] & 0x3F]
    state[64] = _byte(_byte(working[initial[103] & 0x3F] + initial[64]))
    state[11] = _byte(_byte(_word(initial[121]) >> 1))
    working[32] = _byte(_byte((0x1A + 0x4B) ^ 0x80))
    working[52] = _byte(_byte(0xDC ^ (_byte((0x39 & 0xAD) ^ 0x83) // 5)))
    table_45_lookup = working[initial[59] & 0x3F]
    shifted_lookup = _byte(_xor_shifts(((table_22_lookup & 0x90) ^ 0x2A), ((table_22_shift & 2) ^ 7), ((table_22_shift & 2) ^ 1)))
    local[22] = _byte(_byte(shifted_lookup + 0x62))
    working[45] = _byte(_byte((0xFD + (((_word(_byte(table_45_lookup ^ 0x79)) >> 1) & 0x1C) ^ 0x82) - (((2 * 0xFD) + ((table_45_lookup & 0x38) ^ 0x3C)) & 0xF2) + 0x79) ^ 0x79))
    working[53] = _byte(0x5E)
    local[12] = _byte(0x84)
    output_8_lookup = local[initial[75] & 0x3F]
    table_2_left = fixed[initial[198] & 0x3F]
    table_2_right = fixed[initial[163] & 0x3F]
    working[2] = _byte(_byte(0x7C + (((initial[65] & 0x33) | ((table_2_right & table_2_left) & 0xCC)) | ((table_2_right | table_2_left) & 0xC8))))
    state[81] = _byte(_byte((2 * state[239]) + 0xA4))
    difference_left = local[initial[130] & 0x3F]
    difference_right = working[initial[83] & 0x3F]
    working[41] = _byte(_byte(0xA1 ^ (_word(_byte(state[64] ^ 0xFF)) * (initial[151] ^ 0x2D))))
    state_192_shift = working[initial[158] & 0x3F]
    state[192] = _byte(_byte((initial[192] ^ _byte(0x50 << (state_192_shift & 7))) ^ _byte(0x50 >> ((0 - state_192_shift) & 7))))
    combined_left = working[initial[191] & 0x3F]
    combined_right = fixed[initial[175] & 0x3F]
    state[76] = _byte(_byte((0xC6 & 0xDD) ^ 0x86))
    working[49] = _byte(_byte(0x80 + 0x43))
    state[131] = _byte(_byte(initial[131] - ((fixed[initial[160] & 0x3F] // 3) & 0x76)))
    state_10_lookup = local[initial[210] & 0x3F]
    state[10] = _byte(_byte(initial[10] - (~((state_10_lookup & 0xF) | (0xC5 & ((state_10_lookup & 0xF0) ^ 0xF))))))
    working[22] = _byte(_byte(0xE6 - (((working[initial[72] & 0x3F] ^ 0xDD) & initial[139]) & 0xA7)))
    lookup_difference = _byte((difference_right - difference_left) | 8)
    lookup_bias = _byte(0 - lookup_difference - 13)
    local[14] = _byte(_byte( local[initial[48] & 0x3F] - ((fixed[lookup_bias & 0x3F] & (working[11] ^ 0xFF)) | (working[11] & 0x94)) + 0xDA))
    combined_lookups = _byte((combined_left & combined_right) | ((combined_left | combined_right) & 0x7D))
    folded_bits = _rotl(combined_lookups, 1)
    working[51] = _byte(_byte(folded_bits ^ 0xC1))
    output_9_shift = local[initial[146] & 0x3F]
    square_lookup = working[initial[247] & 0x3F]
    working[32] = _byte(_byte(working[32] ^ ((((0xE1 & 0xE2) ^ 0xE2) | (initial[203] & 0xE1)) + 0xD8)))
    output_21_lookup = local[initial[211] & 0x3F]
    state_77_left = fixed[initial[180] & 0x3F]
    state_77_right = fixed[initial[194] & 0x3F]
    state_77_bits = _byte(((initial[23] ^ 0x40) | state_77_left) & 0xB9)
    state[77] = _byte(_byte((((initial[23] & state_77_left) | state_77_bits) & (_word(state_77_right) * 3)) | (((((3 * state_77_right) + 0x80) | (initial[23] & state_77_left)) | state_77_bits) & 0x75)))
    working[57] = _byte(_byte(lookup_difference + 0x6D + 0x4D))
    local[53] = _byte(initial[238])
    local[41] = _byte(_byte(_cube((fixed[lookup_bias & 0x3F] + 0x80) & 0x63)))
    working[29] = _byte(_byte(0x9C - initial[207]))
    local[49] = _byte(_byte((~(((initial[115] & 0x75) | (fixed[initial[113] & 0x3F] & 0x8A)) ^ 0x1B)) ^ 0x78))
    table_36_lookup = working[initial[185] & 0x3F]
    table_36_mask = local[initial[242] & 0x3F]
    working[36] = _byte(_byte((fixed[table_36_lookup & 0x3F] ^ 0xC4) ^ ((table_36_mask & 0x43) | (0x39 & (table_36_mask | 0x43)))))
    local[46] = _byte(_byte((((0x1C & 0xC1) ^ 0xC1) | (_xor_shifts(0xF6, ((0 - initial[128]) & 7), (initial[128] & 7)) & 0x1C)) ^ 0x8A))
    local[48] = _byte(0xD4)
    table_10_lookup = working[initial[166] & 0x3F]
    working[10] = _byte(_byte(0x59 ^ ((0xA7 & (table_10_lookup ^ 0x88)) | (((~(0xA7 ^ 0x79)) | (~(table_10_lookup ^ 0x79))) & 0x51))))
    square_input = _byte((square_lookup & (local[6] ^ 0xFF)) | (local[6] & 0x69))
    squared_lookup = _byte(_word(square_input) * square_input)
    table_34_lookup = working[(squared_lookup & 0x3F) ^ 0xB]
    table_34_mask = working[initial[147] & 0x3F]
    working[34] = _byte(_byte(0xD5 + table_34_lookup + ((initial[53] & table_34_mask) | ((initial[53] | table_34_mask) & 0x33))))
    state_163_left = local[initial[116] & 0x3F]
    state_163_right = local[initial[56] & 0x3F]
    state_163_lookup = working[initial[143] & 0x3F]
    square_adjustment = _byte(squared_lookup ^ 0xCB)
    state[163] = _byte(_byte(initial[163] - (((_word(state_163_lookup) * 3) & (0xD9 ^ 0xFF)) | (0xD9 & ((state_163_right & (square_adjustment ^ 0xFF)) | (square_adjustment & state_163_left))))))
    local[8] = _byte(_byte((0x8C & 0xCB) ^ 0xA7))
    table_7_lookup = fixed[state[76] & 0x3F]
    working[7] = _byte(_byte(0xA8 - ((table_7_lookup & 0x18) | (working[51] & (table_7_lookup | 0x18)))))
    working[2] = _byte(_byte( ((_byte(((_word(_byte(lookup_bias | 0xC3)) * 0xCD) & 0xFC00) >> 10) ^ 0x39) + 0x40) ^ 0x79))
    working[23] = _byte(_byte(0x15 + 5))
    output_0_lookup = fixed[initial[130] & 0x3F]
    table_11_left = local[initial[32] & 0x3F]
    table_11_right = fixed[state[10] & 0x3F]
    working[11] = _byte(_byte(initial[237] & ((table_11_left & table_11_right) | (((table_11_left ^ 0x20) | table_11_right) & 0xDE))))
    state[32] = _byte(_byte(initial[32] - (((initial[111] // 5) & (folded_bits ^ 0x3E)) | (working[51] & 0x19))))
    output_delta = _byte((initial[180] & 0xC3) | 0x10)
    adjustments = [_byte(0 - (_word(_byte((output_0_lookup & 0x88) | 0x17)) * ((output_0_lookup & 0x88) | 0x17)) + 0xE7), 0x78, 0xDD, 0x6F, 0x79, 0xB2, _byte(0 - lookup_difference + 0xB3), 0x88, _byte(output_mask - ((((output_8_lookup + 0xCF) & output_delta) | (((output_8_lookup ^ 0x40) + 0xF) & 0x2D)) | (output_delta & 0x2D)) + 0x1D), _xor_shifts(fixed[initial[127] & 0x3F], (output_9_shift + 0xB6) & 7, ((output_9_shift ^ 0xFF) + 0x53) & 7), 0xA7, square_adjustment, 0x3F, 0x41, 0xB9, 6, 0xE0, 0xBB, working[51], 0xB1, 0x63, _byte(((output_21_lookup ^ 0x18) | 0x9E) + fixed[initial[187] & 0x3F] + 0x2A), 0xC3, 0x3B, 0x7D, _byte(shifted_lookup + 0x62), 0xC3, 0xD3, 0xA5, 0x93, 0x94, 0xDE]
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
    working[26] = _byte(_byte(initial[54] ^ 0x73))
    working[40] = _byte(0xFA)
    local[25] = _byte(0x4B)
    local[47] = _byte(_byte((((local[initial[144] & 0x3F] & 0xEE) ^ 0xFE) + 0x15) ^ 0xCA))
    local[58] = _byte(_byte(0 - initial[97] + 0xE8))
    state[227] = _byte(initial[63])
    local[26] = _byte(_byte( (((0 - (((0xED ^ 0xFF) & 0xC9) | (0xED & (initial[148] + 0x6B))) + 0x31) ^ 0x7D) + 0x80) ^ 0x7D))
    state[34] = _byte(_byte(working[initial[28] & 0x3F] + initial[34] + 0x4B))
    local[8] = _byte(_byte((~(fixed[initial[41] & 0x3F] | 0xED)) | (((0x8E * 0xFD) + 0xBA) & 0xEC)))
    rotation_source = fixed[initial[191] & 0x3F]
    table_2_left = working[initial[103] & 0x3F]
    table_2_right = working[initial[24] & 0x3F]
    working[2] = _byte(_byte((((_word(initial[80]) * table_2_left) & (_word(table_2_right) * 0x9A)) | ((_word(table_2_right) * 0x9A) & 0x76)) | ((_word(initial[80]) * table_2_left) & 0x76)))
    state[199] = _byte(_byte(initial[199] - ((initial[178] & 0xA5) | ((_word(initial[114]) * 3) & 0x5A))))
    working[38] = _byte(_byte(0x41 + fixed[initial[29] & 0x3F]))
    state[95] = _byte(_byte(initial[95] - local[initial[5] & 0x3F]))
    working[15] = _byte(_byte(0xEB + (2 * working[initial[52] & 0x3F]) - _cube(initial[54])))
    working[10] = _byte(_byte((initial[148] + 0x4D) ^ 0x80))
    working[50] = _byte(0x42)
    table_11_lookup = working[initial[184] & 0x3F]
    table_11_shift = working[initial[65] & 0x3F]
    local[14] = _byte(_byte((_word(_byte((local[58] & 0x6D) ^ 0x92)) * ((local[58] & 0x6D) ^ 0x92)) + 0x26))
    local[28] = _byte(_byte(((initial[158] & local[initial[37] & 0x3F]) - initial[51]) ^ 0xAD))
    local[11] = _byte(_xor_shifts(table_11_lookup & 0x81, (table_11_shift & 4) ^ 5, (table_11_shift & 4) ^ 3))
    output_2_shift = working[initial[109] & 0x3F]
    majority_left = fixed[initial[245] & 0x3F]
    majority_right = fixed[initial[45] & 0x3F]
    local[62] = _byte(_byte((((initial[69] + 0x80) & 0x10) | ((_word(initial[112]) * 2) & 0x6C)) ^ 0x6B))
    state_24_mask = local[initial[24] & 0x3F]
    lookup_bias = _byte(0 - (_word(rotation_source) >> 1) + (rotation_source & 0x36) + 0x64)
    rotated_bits = _byte( ((initial[162] & _rotl(rotation_source, 7)) | ((initial[162] | lookup_bias) & 0x18)) ^ 0x63)
    state_24_lookup = fixed[rotated_bits & 0x3F]
    working[42] = _byte(0x96)
    state[24] = _byte(_byte((state_24_lookup | 0xCD) ^ ((state_24_mask ^ 0x7D) & 0x47) ^ 0xE5))
    state_95_bits = _byte(((initial[95] & 0x16) ^ 0x31) + 0x63)
    working[3] = _byte(_byte((state_95_bits & 0x8A) ^ 0x64))
    combined_left = local[initial[74] & 0x3F]
    cubed_bits = _cube(_byte(state_95_bits | (initial[200] + 0x80)))
    combined_right = local[(0 - cubed_bits + 0x16) & 0x3F]
    local[40] = _byte(_byte(_cube(_byte((initial[245] & 0x18) ^ 0x63)) + 0xAE))
    state[174] = _byte(_byte(0 - fixed[working[initial[92] & 0x3F] & 0x3F] - fixed[initial[6] & 0x3F] + initial[174]))
    state_103_lookup = working[initial[59] & 0x3F]
    majority_bits = _byte((majority_right & majority_left) | ((majority_right | majority_left) & state_95_bits))
    table_bits = _byte(((majority_bits & 0x99) | (local[26] & ((majority_bits ^ 0x19) | 0x99))) ^ 0xBE)
    selected_bits = _byte((state_103_lookup & 0x2C) | (table_bits & ((state_103_lookup & 0xD3) ^ 0x2C)))
    shift_source = _byte(initial[21] | fixed[state[34] & 0x3F])
    state[103] = _byte(_byte(initial[103] ^ _xor_shifts(selected_bits, shift_source & 7, (0 - shift_source) & 7)))
    working[60] = _byte(_byte(0x97 + 4))
    state_23_bits = _byte((initial[45] & 0xF4) | ((fixed[initial[173] & 0x3F] // 3) & 9))
    state[23] = _byte(_byte(state_23_bits ^ 2))
    shifted_lookup = _byte(_xor_shifts( fixed[((0xFD ^ 0x7F) + 0xC6) & 0x3F], ((0 - initial[120]) & 7), (initial[120] & 7)))
    scaled_bits = _byte(((3 * rotated_bits) & 0x3D) + rotated_bits)
    state[235] = _byte(_byte(initial[235] ^ ((shifted_lookup & scaled_bits) | ((shifted_lookup | scaled_bits) & 0xDE))))
    working[15] = _byte(_byte(working[15] + 0x32))
    working[53] = _byte(_byte(0x13 ^ ((((0xE1 & 0xBC) ^ 0xBC) & (working[38] ^ 0xFF)) | ((0 - cubed_bits + 0x96) & working[38]))))
    state[126] = _byte(_byte(initial[126] ^ (_word(_byte(local[initial[74] & 0x3F] + 0x3B)) * 3)))
    state[224] = _byte(0xEE)
    state[253] = _byte(initial[146])
    table_36_left = local[state[235] & 0x3F]
    table_36_right = working[initial[111] & 0x3F]
    state[10] = _byte(_byte(initial[10] + 0x7D))
    working[36] = _byte(_byte((((_word(initial[99]) * 2) ^ (((table_36_right ^ 0x5A) & 0xF0) | ((table_36_left ^ 0x7D) & 0xF))) ^ 0xE1) ^ 0x5D))
    output_30_left = working[initial[9] & 0x3F]
    output_30_right = local[initial[168] & 0x3F]
    combined_lookups = _byte(((combined_right ^ 1) & (combined_left ^ 1)) | (0x2C & ((combined_right ^ 1) | (combined_left ^ 1))))
    lookup_index = _byte((_word(combined_lookups) >> 1) - (combined_lookups & 0xC) + 6)
    working[13] = _byte(0xA)
    table_2_mask = local[initial[53] & 0x3F]
    table_2_bits = _byte(fixed[initial[105] & 0x3F] | 0x48)
    working[2] = _byte(_byte((table_2_bits & (table_2_mask ^ 0xFF)) | ((table_2_bits | (table_2_mask ^ 0xFF)) & 0xE8)))
    product = _byte(_word(local[initial[22] & 0x3F]) * fixed[initial[165] & 0x3F])
    working[55] = _byte(_byte(_word(product) * product))
    output_7_lookup = fixed[working[initial[62] & 0x3F] & 0x3F]
    state[252] = _byte(_byte(initial[252] ^ 0x5C))
    working[51] = _byte(_byte(0xFA + (initial[210] | (local[58] + local[(output_7_lookup // 5) ^ 0x34]))))
    state[33] = _byte(_byte(initial[33] - _byte((_word(working[initial[249] & 0x3F]) * 0xA1) >> 1)))
    local[27] = _byte(_byte((_word(initial[217]) * initial[217]) + 0xDC))
    state[172] = _byte(_byte(initial[172] ^ (initial[40] & 0x51) ^ 0xD5))
    working[56] = _byte(_byte((initial[106] & (lookup_index ^ 0x18)) | ((lookup_index ^ 0xA7) & ((initial[22] & 0x24) ^ 0x8B))))
    table_32_lookup = fixed[initial[181] & 0x3F]
    working[32] = _byte(_byte(0xE8 + (((((local[initial[130] & 0x3F] ^ 0x7D) & 0x32) | (fixed[initial[213] & 0x3F] & 0xCD)) ^ 0x30) & ((table_32_lookup & local[8]) | (0xBA & (table_32_lookup | local[8]))))))
    output_18_left = working[initial[165] & 0x3F]
    local[1] = _byte(_byte(local[initial[35] & 0x3F] ^ 0x3C))
    output_18_right = local[initial[85] & 0x3F]
    adjustments = [_byte(lookup_index ^ 0xE7), 0x46, _xor_shifts(_byte(_word(fixed[initial[254] & 0x3F]) * 3), output_2_shift & 7, (0 - output_2_shift) & 7), 0xFA, 0xF, 0x2C, 0xC, _byte((output_7_lookup // 5) ^ 0x74), 0x26, _byte(fixed[initial[136] & 0x3F] + 0x25), 0xBC, 0x6B, 0x48, state_95_bits, 0x48, 0xA1, 0xD0, scaled_bits, _byte((((output_18_right ^ 0x7D) & 0x5E) | ((_word(_byte(output_18_left ^ 0x5A)) * 2) & 0xA0)) ^ 0xFC), 0x3A, table_bits, 0x7B, 0x6B, _byte(0 - cubed_bits + 0x96), 0xEE, 0x42, 0x77, initial[105], 0xFA, 2, _byte(((output_30_left & output_30_right) | (((output_30_left ^ 8) | (output_30_right ^ 9)) & 0x76)) & 0xD6), 0x67]
    for index in range(len(adjustments)):
        slot = index % len(output)
        output[slot] = (output[slot] + adjustments[index]) & 0xFF
    for index in range(64):
        slot = index % len(output)
        output[slot] ^= working[index] ^ local[index]
    return initial, state, working, local, fixed, result_state, result_tables, result_input
