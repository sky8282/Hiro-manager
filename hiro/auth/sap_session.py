"""SAP session MAC key recovery, control program evaluation, and key unpacking."""

from __future__ import annotations

from dataclasses import dataclass

from .backend import expand_aes128_key
from .sap_core import KeyMaterialParameters, decode_key_material, parse_key_material_fields
from .tables_gen import TABLES

AES_SBOX = tuple(TABLES['sap/data/aes.hpp:aes_sbox'])
AES_INV_SBOX = tuple(TABLES['sap/data/aes.hpp:aes_inverse_sbox'])
DECODER_CONSTANTS = bytes(TABLES['sap/data/session.hpp:decoder_constants'])

MAC_OFFSETS = tuple(TABLES['sap/mac_key.hpp:offsets'])
MAC_PAIRS = tuple(TABLES['sap/mac_key.hpp:pairs'])
MAC_ROWS = tuple(TABLES['sap/mac_key.hpp:rows'])
MAC_RAW_SOURCES = tuple(TABLES['sap/mac_key.hpp:sources'])
MAC_RCON = bytes(TABLES['sap/mac_key.hpp:rcon'])
MAC_DIVISORS = tuple(TABLES['sap/mac_key.hpp:divisors'])
MAC_WIDTHS = tuple(TABLES['sap/mac_key.hpp:widths'])
PAIR_SOURCES = tuple(TABLES['sap/mac_key.hpp:sources#2'])
PAIR_OUTPUTS = tuple(TABLES['sap/mac_key.hpp:outputs'])
PAIR_PERMUTATION = tuple(TABLES['sap/mac_key.hpp:permutation'])


def apply_byte_linear_map(columns, value: int) -> int:
    """Apply an 8-column GF(2) linear bit map to one byte ``value``."""
    result = 0
    for bit in range(8):
        if (value >> bit) & 1:
            result ^= columns[bit]
    return result & 0xFF


def aes_mix_columns(block) -> bytes:
    """Apply the AES MixColumns transformation to a 16-byte state block."""
    from .backend import aes_multiply
    out = bytearray(block)
    for base in range(0, 16, 4):
        column = list(block[base:base + 4])
        for row in range(4):
            out[base + row] = (
                aes_multiply(column[row], 2)
                ^ aes_multiply(column[(row + 1) % 4], 3)
                ^ column[(row + 2) % 4]
                ^ column[(row + 3) % 4]
            )
    return bytes(out)


@dataclass(frozen=True)
class MacRound:
    """Linear transformation columns and constant for one SAP MAC round."""

    word_columns: tuple
    pair_columns: tuple
    constant: bytes


@dataclass(frozen=True)
class MacParameters:
    """Word bias and eight-round transformation parameters for SAP MAC recovery."""

    word_bias: bytes
    rounds: tuple


def mac_parameters(constants: bytes = DECODER_CONSTANTS) -> MacParameters:
    """Parse ``MacParameters`` from the 596-byte SAP decoder constants buffer."""
    if len(constants) < 596:
        raise ValueError('decoder constants are too short for MAC parameters')
    cursor = 48
    word_bias = constants[cursor:cursor + 4]
    cursor += 4
    rounds = []
    for _ in range(8):
        word_columns = tuple(constants[cursor + 8 * index:cursor + 8 * index + 8] for index in range(4))
        cursor += 32
        pair_columns = tuple(constants[cursor + 8 * index:cursor + 8 * index + 8] for index in range(4))
        cursor += 32
        rounds.append(MacRound(
            word_columns=word_columns,
            pair_columns=pair_columns,
            constant=constants[cursor:cursor + 4],
        ))
        cursor += 4
    return MacParameters(word_bias=word_bias, rounds=tuple(rounds))


def mac_raw_round_words(field: bytes, bias: bytes) -> bytes:
    """Assemble the 144 bytes of raw round words from a 576-byte SAP MAC field."""
    if len(field) != 576:
        raise ValueError('expected SAP MAC field576')
    sources = [MAC_RAW_SOURCES[row * 4:(row + 1) * 4] for row in range(9)]
    result = bytearray(144)
    for round_index in range(9):
        for word in range(4):
            for byte in range(4):
                result[16 * round_index + 4 * word + byte] = (
                    field[sources[round_index][word] + byte]
                    ^ field[208 + 4 * ((round_index + word) % 4) + byte]
                    ^ bias[byte]
                )
    return bytes(result)


def recover_mac_key_from_second_words(observed) -> bytes:
    """Recover and verify the base AES-128 MAC key from observed round-key words."""
    # observed[i] is word 1 of round key 9-i; the redundant words are checked.
    second: list[bytes] = [b''] * 10
    for index, word in enumerate(observed):
        second[9 - index] = bytes(word)
    first: list[bytes] = [bytes(4)] * 16
    for round_index in range(3, 10):
        first[round_index] = bytes(
            second[round_index][byte] ^ second[round_index - 1][byte] for byte in range(4)
        )

    def last(round_index: int) -> bytes:
        difference = bytes(first[round_index + 1][byte] ^ first[round_index][byte] for byte in range(4))
        return bytes((
            AES_INV_SBOX[difference[3]],
            AES_INV_SBOX[difference[0] ^ MAC_RCON[round_index + 1]],
            AES_INV_SBOX[difference[1]],
            AES_INV_SBOX[difference[2]],
        ))

    last3 = last(3)
    last4 = last(4)
    initial = bytearray(16)
    for byte in range(4):
        initial[byte] = first[4][byte]
        initial[4 + byte] = second[4][byte]
        initial[8 + byte] = last4[byte] ^ last3[byte]
        initial[12 + byte] = last4[byte]
    current = bytes(initial)
    for round_index in range(4, 0, -1):
        previous = bytearray(16)
        for byte in range(4, 16):
            previous[byte] = current[byte] ^ current[byte - 4]
        transformed = (
            AES_SBOX[previous[13]] ^ MAC_RCON[round_index],
            AES_SBOX[previous[14]],
            AES_SBOX[previous[15]],
            AES_SBOX[previous[12]],
        )
        for byte in range(4):
            previous[byte] = current[byte] ^ transformed[byte]
        current = bytes(previous)
    schedule = expand_aes128_key(current)
    for index, word in enumerate(observed):
        expected = bytes(schedule[9 - index][4:8])
        if bytes(word) != expected:
            raise ValueError('prepared SAP material does not form an AES-128 key schedule')
    return current


def recover_mac_key(field: bytes, prepared_pool: bytes, parameters: MacParameters) -> bytes:
    """Recover the 16-byte SAP MAC key from ``field`` and ``prepared_pool``."""
    if len(prepared_pool) != 576:
        raise ValueError('expected prepared SAP pool576')
    words = mac_raw_round_words(field, parameters.word_bias)
    observed = [bytearray(4) for _ in range(8)]
    for round_index in range(8):
        item = parameters.rounds[round_index]
        transformed = bytearray(4)
        for byte in range(4):
            transformed[byte] = apply_byte_linear_map(
                item.word_columns[byte], words[16 * (8 - round_index) + 4 + byte]
            )
        mixed = aes_mix_columns(bytes(transformed) + bytes(12))
        for byte in range(4):
            observed[round_index][byte] = mixed[byte] ^ item.constant[byte]
        for j in range(4):
            address = MAC_OFFSETS[round_index] + 2 * MAC_PAIRS[j]
            total = (prepared_pool[address] + prepared_pool[address + 1]) & 0xFF
            observed[round_index][MAC_ROWS[j]] ^= apply_byte_linear_map(item.pair_columns[j], total)
    return recover_mac_key_from_second_words([bytes(word) for word in observed])


def mac_control_program(field: bytes):
    """Derive the 16x11 width schedule controlling SAP MAC pair summation."""
    if len(field) != 576:
        raise ValueError('expected SAP MAC field576')
    program = [[0] * 11 for _ in range(16)]
    divisors = [MAC_DIVISORS[i * 4:(i + 1) * 4] for i in range(3)]
    for index in range(44):
        source = 224 + index if index < 32 else 192 + index - 32
        value = field[source] ^ field[48 + index % 16]
        for digit in range(4):
            program[4 * (index % 4) + digit][index // 4] = MAC_WIDTHS[(value % divisors[index // 16][digit]) & 3]
    seed = (field[193] ^ field[49]) & 15
    for column in range(11):
        cost = sum(row[column] for row in program)
        row = seed
        while cost > 32:
            cost -= program[row][column] - 1
            program[row][column] = 1
            row = (row + 5) & 15
    return program


def prepare_mac_pair_sums(field: bytes, masks: bytes) -> bytes:
    """Compute the 576-byte prepared pair-sum pool from ``field`` and ``masks``."""
    if len(masks) != 2304:
        raise ValueError('expected SAP pair masks2304')
    program = mac_control_program(field)
    pool = bytearray(576)
    for stage in range(9):
        cursor = 0
        for row in range(16):
            width = program[row][stage + 1]
            value = 0x66
            for byte in range(width):
                value ^= field[PAIR_SOURCES[stage] + cursor + byte]
                value ^= masks[256 * stage + 16 * row + ((cursor + byte) & 15)]
            pool[PAIR_OUTPUTS[stage] + 2 * PAIR_PERMUTATION[row] + 1] = value & 0xFF
            cursor += width
    return bytes(pool)


def recover_mac_key_from_field(field: bytes, parameters: MacParameters, masks: bytes) -> bytes:
    """Prepare pair sums for ``field`` and recover the 16-byte SAP MAC key."""
    return recover_mac_key(field, prepare_mac_pair_sums(field, masks), parameters)


def decode_session_keys(encoded_material: bytes, loader: KeyMaterialParameters, position_mask: bytes,
                       parameters: MacParameters, pair_masks: bytes,
                       expected_nonce: bytes = b'') -> tuple:
    """Decode SAP setup reply key material, check ``expected_nonce``, and return ``(mac, key)``."""
    logical = decode_key_material(encoded_material, loader)
    fields = parse_key_material_fields(logical, position_mask)
    if expected_nonce:
        if len(expected_nonce) != 16:
            raise ValueError('expected SAP setup nonce16')
        difference = 0
        for byte in range(16):
            difference |= fields.final_field[byte] ^ expected_nonce[byte]
        if difference:
            raise ValueError('SAP reply does not match the setup nonce')
    mac = recover_mac_key_from_field(fields.large_fields[1], parameters, pair_masks)
    return mac, fields.small_fields[2]
