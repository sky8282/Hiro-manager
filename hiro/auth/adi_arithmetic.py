"""Store 档案（272 字节 secondary）的算术哈希与 OTP 派生实现。

对应参考实现中的 arithmetic_hash 与 generate_store_otp，全部 32 位词运算均显式按
MASK32 (0xFFFFFFFF) 回绕。
"""
from __future__ import annotations

from typing import Sequence

from .adi_core import (
    MASK32,
    compute_otp_mac,
    expand_arithmetic_digest,
    store_counter_message,
)
from .tables_gen import TABLES

# arithmetic_hash 初始状态（8 个 32 位无符号词）与 64 个轮常量
ARITHMETIC_INITIAL_STATE = tuple(TABLES['adi/data/tables.hpp:arithmetic_hash_initial_state'])
ARITHMETIC_ROUND_CONSTANTS = tuple(TABLES['adi/data/tables.hpp:arithmetic_hash_round_constants'])


def _rotr(value: int, bits: int) -> int:
    """32 位无符号循环右移。"""
    value &= MASK32
    return ((value >> bits) | (value << (32 - bits))) & MASK32


def arithmetic_hash_round(
    state: Sequence[int],
    message: int,
    constant: int,
) -> tuple[int, int, int, int, int, int, int, int]:
    """执行单轮 arithmetic_hash 压缩状态更新。"""
    a, b, c, d, e, f, g, h = (word & MASK32 for word in state)
    message &= MASK32
    constant &= MASK32
    first = (
        h
        + _rotr(e, 25)
        + (_rotr(e, 6) ^ _rotr(e, 11))
        + 2 * g
        + e
        + (f ^ e)
        + message
        + constant
    ) & MASK32
    second = (
        c
        - a
        - (a ^ c)
        + 2 * b
        + _rotr(a, 2)
        - _rotr(a, 13)
        - _rotr(a, 22)
    ) & MASK32
    return ((first + second) & MASK32, a, b, c, (d + first) & MASK32, e, f, g)


def arithmetic_hash_schedule_word(
    oldest: int,
    fifteen: int,
    seven: int,
    two: int,
) -> int:
    """计算消息扩展调度表的下一个 32 位字。"""
    oldest &= MASK32
    fifteen &= MASK32
    seven &= MASK32
    two &= MASK32
    first = (_rotr(fifteen, 7) + _rotr(fifteen, 18) - (fifteen >> 3)) & MASK32
    second = (_rotr(two, 17) - _rotr(two, 19) - (two >> 10)) & MASK32
    return (seven - oldest + (first ^ second)) & MASK32


def arithmetic_hash_compress(
    initial: Sequence[int],
    block: bytes,
) -> tuple[int, int, int, int, int, int, int, int]:
    """对单个 64 字节消息分组执行 64 轮压缩与状态合并。"""
    if len(block) != 64:
        raise ValueError('arithmetic_hash compression groups must be 64 bytes')
    words = [int.from_bytes(block[index * 4:index * 4 + 4], 'big') for index in range(16)]
    for index in range(16, 64):
        words.append(
            arithmetic_hash_schedule_word(
                words[index - 16],
                words[index - 15],
                words[index - 7],
                words[index - 2],
            )
        )
    init = tuple(word & MASK32 for word in initial)
    state = init
    for index, word in enumerate(words):
        state = arithmetic_hash_round(state, word, ARITHMETIC_ROUND_CONSTANTS[index])
    # 压缩后处理符号序列严格对应参考实现：- - - + - + ^ ^
    return (
        (state[0] - init[0]) & MASK32,
        (state[1] - init[1]) & MASK32,
        (state[2] - init[2]) & MASK32,
        (state[3] + init[3]) & MASK32,
        (state[4] - init[4]) & MASK32,
        (state[5] + init[5]) & MASK32,
        (state[6] ^ init[6]) & MASK32,
        (state[7] ^ init[7]) & MASK32,
    )


def arithmetic_hash(message: bytes) -> bytes:
    """计算任意长度字节串的 32 字节 arithmetic_hash 摘要。"""
    state = ARITHMETIC_INITIAL_STATE
    complete = len(message) - len(message) % 64
    for offset in range(0, complete, 64):
        state = arithmetic_hash_compress(state, bytes(message[offset:offset + 64]))
    # SHA-256 风格填充：末尾追加 0x80，零填充后附 64 位大端位长度
    tail = bytearray(128)
    remaining = len(message) - complete
    tail[:remaining] = message[complete:]
    tail[remaining] = 0x80
    padded = 64 if remaining < 56 else 128
    bit_length = len(message) * 8
    for byte in range(8):
        tail[padded - 1 - byte] = (bit_length >> (byte * 8)) & 0xFF
    for offset in range(0, padded, 64):
        state = arithmetic_hash_compress(state, bytes(tail[offset:offset + 64]))
    return b''.join(word.to_bytes(4, 'big') for word in state)


def derive_arithmetic_hash_material(seed: bytes, counter: int) -> tuple[bytes, bytes, bytes]:
    """派生 Store OTP 所需的 3 组 32 字节摘要材料。"""
    seed_hash = arithmetic_hash(seed)
    return (
        seed_hash,
        arithmetic_hash(expand_arithmetic_digest(seed_hash)),
        arithmetic_hash(store_counter_message(seed, counter)),
    )


def generate_store_otp(seed: bytes, counter: int, device_key: bytes) -> bytes:
    """生成 Store 档案的 16 字节 OTP payload。"""
    return compute_otp_mac(derive_arithmetic_hash_material(seed, counter), device_key)
