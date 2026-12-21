"""Store secondary state decoding and device key extraction helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TypedDict, cast

from .adi_core import aes_block_decrypt, xorshift_decode
from .backend import recover_aes128_key
from .parameters import store as store_parameters
from .store_tables import KEY_OUTPUT_MAPS, MATRIX_CODECS
from .tables_gen import TABLES

WORD_MASK = bytes(xorshift_decode([0x7E, 0x20, 0xB9, 0x8B], 8, 0xC84575C4))
ENCODED_KEY_OFFSETS = bytes(TABLES['adi/data/tables.hpp:encoded_key_offsets'])
DECODED_KEY_OFFSETS = bytes(TABLES['adi/data/tables.hpp:decoded_key_offsets'])


def _linear(columns: Sequence[int], value: int) -> int:
    result = 0
    for bit in range(8):
        if (value >> bit) & 1:
            result ^= columns[bit]
    return result & 0xFF


@dataclass(frozen=True)
class AffineMap:
    """8-bit affine transformation over GF(2) used during store key recovery."""

    offset: int
    basis: bytes

    def apply(self, value: int) -> int:
        """Apply this affine map to a single byte value."""
        return self.offset ^ _linear(self.basis, value)


def decode_store_secondary(ciphertext: bytes) -> bytes:
    """Decrypt a secondary store state buffer using the configured cipher parameters."""
    # CBC-style decode with a byte permutation in the output placement.
    parameters = store_parameters().secondary_cipher
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError('store secondary input must be complete AES blocks')
    previous = parameters.iv
    out = bytearray(len(ciphertext))
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        plaintext = aes_block_decrypt(parameters.key, block)
        for index in range(16):
            value = plaintext[index] ^ previous[index] ^ parameters.whitening[index]
            out[offset + (index ^ 3)] = parameters.output_maps[index % 4].apply(value)
        previous = block
    return bytes(out)


class _ColumnSpec(TypedDict):
    source_byte: int
    row_mask: int
    column_map: bytes


class _MatrixCodec(TypedDict):
    offset: int
    basis_offset: bytes
    columns: list[_ColumnSpec]


def decode_store_byte_maps(parameters: bytes) -> tuple[AffineMap, ...]:
    """Expand a 64-byte matrix parameter block into four ``AffineMap`` instances."""
    if len(parameters) != 64:
        raise ValueError('expected a 64-byte matrix block')
    maps = []
    for codec in cast(Sequence[_MatrixCodec], MATRIX_CODECS):
        basis = bytearray(codec['basis_offset'])
        for column in codec['columns']:
            image = _linear(column['column_map'], parameters[column['source_byte']])
            for bit in range(8):
                if column['row_mask'] & (1 << bit):
                    basis[bit] ^= image
        maps.append(AffineMap(offset=codec['offset'], basis=bytes(basis)))
    return tuple(maps)


def decode_store_device_key(secondary: bytes) -> bytes:
    """Recover the 16-byte AES-128 store device key from a 272-byte secondary block."""
    if len(secondary) != 272:
        raise ValueError('expected a 272-byte store secondary block')
    maps = decode_store_byte_maps(secondary[208:272])
    final_round_key = bytearray(16)
    for index in range(16):
        position = 160 + index
        encoded = (
            secondary[position]
            ^ secondary[176 + position % 32]
            ^ WORD_MASK[index % 4]
            ^ ENCODED_KEY_OFFSETS[index]
        )
        intermediate = _linear(maps[index % 4].basis, encoded)
        final_round_key[index ^ 3] = (
            _linear(KEY_OUTPUT_MAPS[8 * (index % 4):8 * (index % 4) + 8], intermediate)
            ^ DECODED_KEY_OFFSETS[index]
        )
    return recover_aes128_key(bytes(final_round_key))
