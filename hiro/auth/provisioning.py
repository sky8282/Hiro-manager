"""ADI provisioning response key decoding and PTM packet decryption helpers."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .adi_core import aes_block_decrypt, aes_block_encrypt
from .backend import expand_aes128_key

PTM_LENGTHS = (311, 375, 487, 503)
PTM_MARKER = 0xED9281D8


@dataclass(frozen=True)
class MatrixColumn:
    """Single source-byte linear column entry within a provisioning ``MatrixCodec``."""

    source_byte: int
    row_mask: int
    column_map: bytes


@dataclass(frozen=True)
class MatrixCodec:
    """Affine 8x8 matrix decoder specification for provisioning response keys."""

    offset: int
    basis_offset: bytes
    columns: tuple


@dataclass(frozen=True)
class ResponseKeyParameters:
    """Parameters required to reconstruct the AES round keys from SPIM material."""

    input_matrix_codecs: tuple
    encoded_key_maps: tuple
    decoded_key_maps: tuple
    round_key_masks: bytes


@dataclass(frozen=True)
class SpimParameters:
    """AES-CBC key and IV used to decrypt a 240-byte SPIM ciphertext."""

    key: bytes
    iv: bytes


@dataclass(frozen=True)
class EndParameters:
    """Combined SPIM, response-key, and key-derivation parameters for PTM payloads."""

    spim: SpimParameters
    response_key: ResponseKeyParameters
    key_derivation_key: bytes


@dataclass(frozen=True)
class EndPacketParameters:
    """Payload decryption and packet authentication parameters for PTM responses."""

    payload: EndParameters
    authentication_key: bytes


def apply_linear(basis: bytes, value: int) -> int:
    """Apply an 8-byte GF(2) linear map ``basis`` to a single byte ``value``."""
    result = 0
    for bit in range(8):
        if (value >> bit) & 1:
            result ^= basis[bit]
    return result & 0xFF


def invert_provisioning_byte_map(basis: bytes) -> bytes:
    """Invert an invertible 8x8 bit matrix over GF(2) via Gaussian elimination."""
    # Gaussian elimination on [matrix | identity], one byte per vector.
    if len(basis) != 8:
        raise ValueError('a byte linear map needs eight columns')
    rows = []
    for row in range(8):
        value = 1 << (8 + row)
        for column in range(8):
            if basis[column] & (1 << row):
                value |= 1 << column
        rows.append(value)
    for column in range(8):
        pivot = column
        while pivot < 8 and (rows[pivot] & (1 << column)) == 0:
            pivot += 1
        if pivot == 8:
            raise ValueError('the linear map is singular')
        rows[column], rows[pivot] = rows[pivot], rows[column]
        for row in range(8):
            if row != column and (rows[row] & (1 << column)) != 0:
                rows[row] ^= rows[column]
    inverse = bytearray(8)
    for column in range(8):
        for row in range(8):
            if rows[row] & (1 << (8 + column)):
                inverse[column] |= 1 << row
    return bytes(inverse)


def decode_response_input_matrices(encoded: bytes, parameters: ResponseKeyParameters) -> tuple:
    """Expand the 64-byte encoded matrix block into four 8-byte GF(2) matrices."""
    if len(encoded) != 64:
        raise ValueError('expected a 64-byte matrix block')
    result = []
    for codec in parameters.input_matrix_codecs:
        basis = bytearray(codec.basis_offset)
        for column in codec.columns:
            if column.source_byte >= len(encoded):
                raise ValueError('SPIM matrix codec has an invalid source byte')
            image = apply_linear(column.column_map, encoded[column.source_byte])
            for bit in range(8):
                if column.row_mask & (1 << bit):
                    basis[bit] ^= image
        result.append(bytes(basis))
    return tuple(result)


def decode_response_round_keys(material: bytes, parameters: ResponseKeyParameters):
    """Recover and verify the 11 AES-128 round keys from 240 bytes of SPIM material."""
    if len(material) != 240:
        raise ValueError('expected 240 bytes of SPIM response material')
    matrices = decode_response_input_matrices(material[176:240], parameters)
    inverses = tuple(invert_provisioning_byte_map(matrix) for matrix in matrices)
    schedule = [[0] * 16 for _ in range(11)]
    for position in range(len(parameters.round_key_masks)):
        row = position % 4
        encoded = apply_linear(parameters.encoded_key_maps[row], material[position]) ^ parameters.round_key_masks[position]
        decoded = apply_linear(inverses[row], encoded & 0xFF)
        schedule[position // 16][position % 16] = apply_linear(parameters.decoded_key_maps[row], decoded)
    round_keys = [bytes(block) for block in schedule]
    if round_keys != [bytes(block) for block in expand_aes128_key(round_keys[0])]:
        raise ValueError('SPIM response round keys do not form an AES-128 schedule')
    return round_keys


def decode_response_key(material: bytes, parameters: ResponseKeyParameters) -> bytes:
    """Return the base 16-byte AES-128 response key decoded from SPIM material."""
    return decode_response_round_keys(material, parameters)[0]


def decode_spim_material(ciphertext: bytes, parameters: SpimParameters) -> bytes:
    """Decrypt a 240-byte SPIM ciphertext using ``parameters``."""
    if len(ciphertext) != 240:
        raise ValueError('expected 240 SPIM ciphertext bytes')
    previous = parameters.iv
    out = bytearray(240)
    for offset in range(0, 240, 16):
        block = ciphertext[offset:offset + 16]
        plaintext = aes_block_decrypt(parameters.key, block)
        for index in range(16):
            out[offset + index] = plaintext[index] ^ previous[index]
        previous = block
    return bytes(out)


def derive_end_payload_key(spim_ciphertext: bytes, trust_key: bytes, parameters: EndParameters) -> bytes:
    """Derive the 16-byte PTM payload decryption key from ``spim_ciphertext`` and ``trust_key``."""
    material = decode_spim_material(spim_ciphertext, parameters.spim)
    response_key = decode_response_key(material, parameters.response_key)
    intermediate = aes_block_encrypt(response_key, trust_key)
    return aes_block_encrypt(parameters.key_derivation_key, intermediate)


def read_end_word(data: bytes, offset: int = 0) -> int:
    """Read an unsigned big-endian 32-bit word from ``data`` at ``offset``."""
    return int.from_bytes(data[offset:offset + 4], 'big')


def transform_end_digest(digest: bytes, key: bytes) -> bytes:
    """Encrypt the first 16 bytes of a 20-byte SHA-1 digest with AES under ``key``."""
    # The reference returns the full 20-byte digest with its first block
    # replaced by the encrypted one, so the four trailing SHA1 bytes stay.
    if len(digest) != 20:
        raise ValueError('digest must be 20 bytes')
    block = bytes(digest[:16])
    return aes_block_encrypt(key, block) + bytes(digest[16:20])


def has_end_packet_format(packet: bytes) -> bool:
    """Return ``True`` if ``packet`` matches a supported version-4 PTM packet layout."""
    if len(packet) not in PTM_LENGTHS:
        return False
    version = read_end_word(packet, 0)
    payload_size = read_end_word(packet, 20)
    marker = read_end_word(packet, len(packet) - 31)
    return version == 4 and payload_size == len(packet) - 55 and marker == PTM_MARKER


def compute_end_packet_tag(packet: bytes, key: bytes) -> bytes:
    """Compute the 20-byte transformed SHA-1 tag over the body of ``packet``."""
    if len(packet) not in PTM_LENGTHS:
        raise ValueError('unsupported PTM version-4 packet length')
    body = packet[4:len(packet) - 27]
    return transform_end_digest(hashlib.sha1(body).digest(), key)


def verify_end_packet(packet: bytes, key: bytes) -> bool:
    """Validate the PTM packet framing and constant-time authentication tag."""
    if not has_end_packet_format(packet):
        return False
    expected = compute_end_packet_tag(packet, key)
    difference = 0
    start = len(packet) - 27
    for index in range(len(expected)):
        difference |= expected[index] ^ packet[start + index]
    return difference == 0


def decrypt_authenticated_end_packet(spim_ciphertext: bytes, packet: bytes, trust_key: bytes,
                                     parameters: EndPacketParameters) -> bytes:
    """Verify a PTM end packet and decrypt its payload using ``spim_ciphertext`` and ``trust_key``."""
    if not verify_end_packet(packet, parameters.authentication_key):
        raise ValueError('PTM packet framing or authentication is invalid')
    key = derive_end_payload_key(spim_ciphertext, trust_key, parameters.payload)
    previous = bytes(packet[4:20])
    size = len(packet) - 55
    out = bytearray(size)
    for offset in range(0, size, 16):
        block = packet[24 + offset:24 + offset + 16]
        plaintext = aes_block_decrypt(key, block)
        for index in range(min(16, size - offset)):
            out[offset + index] = plaintext[index] ^ previous[index]
        previous = block
    return bytes(out)
