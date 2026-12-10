"""Hardware-hash seed expansion, mixing, and digest derivation for provisioning."""

from __future__ import annotations

import hashlib

from .provisioning_adjust import adjust_hardware_mixer, adjust_hardware_seed

STATE_SIZE = 384


def _rotl8(value: int, count: int) -> int:
    value &= 0xFF
    count &= 7
    return ((value << count) | (value >> (8 - count))) & 0xFF


def _mix_state(state: bytearray, distance_forward: bool) -> None:
    for index in range(1536):
        if distance_forward:
            first = state[(index + STATE_SIZE - 13 % STATE_SIZE) % STATE_SIZE]
            second = state[(index + STATE_SIZE - 57 % STATE_SIZE) % STATE_SIZE]
            third = state[(index + STATE_SIZE - 155 % STATE_SIZE) % STATE_SIZE]
        else:
            # The reference subtracts in uint32 space, so wrap before the modulo.
            first = state[((index - 13) & 0xFFFFFFFF) % STATE_SIZE]
            second = state[((index - 57) & 0xFFFFFFFF) % STATE_SIZE]
            third = state[((index - 155) & 0xFFFFFFFF) % STATE_SIZE]
        slot = index % STATE_SIZE
        value = state[slot]
        value = (value ^ _rotl8(first, 3)) + _rotl8(second, 5) - _rotl8(third, 7)
        state[slot] = value & 0xFF


def make_provisioning_hardware_seed(hardware_hash: bytes, parameters: bytes) -> bytes:
    """Expand a 20-byte ``hardware_hash`` into an intermediate provisioning hardware seed."""
    if len(hardware_hash) != 20 or len(parameters) != 128:
        raise ValueError('expected a 20-byte hardware hash and 128 parameters')
    length_sum = 43
    for index in range(146):
        length_sum = (length_sum + 14 * (hardware_hash[index % 20] % 177)) % 177
    output = bytearray([0xE5]) * (80 + length_sum)
    state = bytearray(STATE_SIZE)
    for index in range(STATE_SIZE):
        state[index] = hardware_hash[index % 20]
    _mix_state(state, distance_forward=True)
    _, state, _, _, _, _, _, _ = adjust_hardware_seed(state, output, parameters)
    size = len(output)
    for index in range(STATE_SIZE):
        output[index % size] ^= state[index]
    for index in range(256):
        first = output[(index + size - 7 % size) % size]
        second = output[(index + size - 37 % size) % size]
        third = output[(index + size - 177 % size) % size]
        output[index % size] ^= _rotl8(first, 1) ^ _rotl8(second, 6) ^ _rotl8(third, 5)
    for index in range(size):
        output[index] = (output[index] - 0x92) & 0xFF
    return bytes(output)


def mix_provisioning_hardware_seed(data: bytes, parameters: bytes) -> bytes:
    """Mix an intermediate hardware seed buffer using the second 128-byte parameter block."""
    if not 80 <= len(data) <= 256 or len(parameters) != 128:
        raise ValueError('expected 80..256 input bytes and 128 parameters')
    size_input = len(data)
    length_sum = 11
    for index in range(size_input + 172):
        decoded = (data[index % size_input] + 0x92) & 0xFF
        length_sum = (length_sum + 34 * (decoded % 41)) % 41
    output = bytearray([0x87]) * (20 + length_sum)
    state = bytearray(STATE_SIZE)
    for index in range(STATE_SIZE):
        state[index] = (data[index % size_input] + 0x92) & 0xFF
    _mix_state(state, distance_forward=False)
    _, state, _, _, _, _, _, _ = adjust_hardware_mixer(state, output, parameters)
    size = len(output)
    for index in range(STATE_SIZE):
        output[index % size] ^= state[index]
    for index in range(256):
        first = output[((index - 7) & 0xFFFFFFFF) % size]
        second = output[((index - 37) & 0xFFFFFFFF) % size]
        third = output[((index - 177) & 0xFFFFFFFF) % size]
        output[index % size] ^= _rotl8(first, 1) ^ _rotl8(second, 6) ^ _rotl8(third, 5)
    return bytes(output)


def make_provisioning_hardware_digest(hardware_hash: bytes, parameters: bytes) -> bytes:
    """Derive the 20-byte provisioning hardware digest from ``hardware_hash`` and 256 parameters."""
    if len(parameters) != 256:
        raise ValueError('expected 256 parameters')
    seed = make_provisioning_hardware_seed(hardware_hash, parameters[:128])
    return hashlib.sha1(mix_provisioning_hardware_seed(seed, parameters[128:])).digest()