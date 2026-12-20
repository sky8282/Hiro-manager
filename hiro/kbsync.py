"""Pure-Python kbsync packet generation (164B, header 00040004)."""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from typing import Optional

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def _aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(data) + enc.finalize()

    def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(data) + enc.finalize()

    def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(data) + dec.finalize()
except ImportError:  # pragma: no cover
    from Crypto.Cipher import AES  # type: ignore

    def _aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_ECB).encrypt(data)

    def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_CBC, iv).encrypt(data)

    def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


KBSYNC_HEADER = b'\x00\x04\x00\x04'
KBSYNC_LENGTH = 164
CONTEXT_LENGTH = 12
INNER_LENGTH = 128
MAC_LENGTH = 20
VALID_HARDWARE_LENGTHS = (6, 18, 20)

FIXED_RECORD_MAGIC = 0x92DA105C
POSTHASH_INPUT_MASK = bytes.fromhex('0e14635dc426fcd760c73a14dec416dc')
POSTHASH_KEY = bytes.fromhex('9ea3849961020c95fd51e296fe1b720c')
PACKET_IV = bytes.fromhex('934db640fb2035a135f98dd6bbdfb2ab')
MAC_KEY_MASK = bytes.fromhex('02c140a39eafbd1a711dc4a77e3d645d')

PREHASH_TEMPLATE = bytes.fromhex(
    '187c22473292a756c0e8e8d496366ede6d0a4188f6a0e461ec3e036613a89186'
    '73bf9fbd38a9868cba425b4cf23ec9e96075f8057dbcbaff40344b4832e11189'
    'adad5d152e4d46bee04eed5d2f0af5c5cf03725909cc7cd7535b2848f2ca282a'
    'dd0054334157a9db24bddef35ae154e426f4b6665ccf287611729cc5e5e0339c'
    'e5be6067ecea4c0dd64a87bc0a94d36aa995d3b80c4629c789059274ec227fce'
    '20187dc5d0ea920c55d4f1c40afb3fcc836acee0a7b97be6b3df727c2c39c225'
    '97dbb490e165a89076d7e22d451d711d925c4697ec24f22f6da9448ac44c0b94'
    '33def61859cb6b15e0f846f43cd77185795d434c744ef8bf82c9c71bfa8f81'
)
PREHASH_TABLE = bytes.fromhex(
    '20dda3b8b9f8dc2aaba417db86a8b73163cfd3cffc43a8559938dda047ce3d31'
    '3c7553871d2f08c2404988a0883a61a36bb329abc16bfe68599e332899779ebf'
)
PREHASH_PAD = bytes.fromhex(
    'dd25bc389d4f3e1ed4bcc4011c866691b61019b9725faf95df307ec21e3e3584'
    '3d1d5603c30da989d1359141b1cc6dbd24137e36531a8bbe321b20e1aca2c04c'
)
K_SCRAMBLE = bytes.fromhex(
    '3d3539393d3539393d5559595d5559595d5559595d5559595d757979'
)

_PREHASH_FIXED_TABLE = bytes.fromhex(
    '993ae54f4b74a3bfbe23753bd527bfb50ab48fcb71875a3b6e7e9130729183ea'
    '50d64ade7f0f542243d7712ef39846cefb6fffbde1ab34529bb0fd5f568c535d'
)
_MIX319_ADD_END = ((-0x41) * 0xA7) & 0xFF


def _rol8(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _maj(a: int, b: int, c: int) -> int:
    return (a & b) | (c & (a | b))


def _mux(s: int, t: int, f: int) -> int:
    return (s & t) | ((s ^ 0xFF) & f)


def sample_nonzero(length: int) -> bytes:
    """Return cryptographically random bytes with no 0x00 octets."""
    if length < 0:
        raise ValueError('length must be non-negative')
    out = bytearray()
    while len(out) < length:
        chunk = os.urandom(max(length - len(out) + 8, 16))
        for byte in chunk:
            if byte != 0:
                out.append(byte)
                if len(out) == length:
                    break
    return bytes(out)


def hardware_from_guid(guid: str) -> bytes:
    """Extract raw hardware bytes (6B, 18B, or 20B) from a dotted or hex guid string."""
    if not isinstance(guid, str) or not guid.strip():
        raise ValueError('guid must be a non-empty string')
    head = guid.strip().split('.', 1)[0].strip()
    try:
        raw = bytes.fromhex(head)
    except ValueError as exc:
        raise ValueError(f'guid prefix is not valid hex: {head!r}') from exc
    if len(raw) not in VALID_HARDWARE_LENGTHS:
        raise ValueError(
            f'hardware length must be one of {VALID_HARDWARE_LENGTHS}, got {len(raw)}B'
        )
    return raw


def padded_integer(value: int, random_bits: int) -> int:
    """Encode a 1..27-bit unsigned integer into the 32-bit padded record format."""
    if value < 0:
        raise ValueError('padded_integer value must be non-negative')
    width = 1 if value == 0 else value.bit_length()
    if width > 27:
        raise ValueError(f'padded_integer value exceeds 27 bits: {value:#x}')
    return (((random_bits << width) & 0x07FFFFFF) | (width << 27) | value) & 0xFFFFFFFF


def decode_padded_integer(word: int) -> tuple[int, int]:
    """Decode a 32-bit padded record integer into (value, random_bits)."""
    width = (word >> 27) & 0x1F
    if width == 0 or width > 27:
        raise ValueError(f'invalid padded integer width {width} in word {word:#010x}')
    mask = (1 << width) - 1
    value = word & mask
    rand_bits = (word & 0x07FFFFFF) >> width
    return value, rand_bits


def _prehash_byte_kernel(state319: bytes, table64: bytes, pad64: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if len(state319) != 319 or len(table64) != 64 or len(pad64) != 64:
        raise ValueError("expected lengths (319, 64, 64)")
    st = bytearray(state319)
    tab = bytearray(table64)
    pad = bytearray(pad64)
    out = bytearray([0xED] * 16)
    tab[15] = (((pad64[12] & 0x90) + (0x2D - _mux(pad64[4], table64[20], state319[7]))) & 0xFF)
    lk_0 = _PREHASH_FIXED_TABLE[(state319[43] & 0x3F)]
    pad[41] = ((0x11 - ((lk_0 << 2) & 0xE0)) & 0xFF)
    pad[14] = ((pad64[14] + (-((((state319[56] ^ 0x87) & (table64[62] ^ 0xFF)) ^ 0x87) // 3))) & 0xFF)
    lk_1 = _PREHASH_FIXED_TABLE[(state319[48] & 0x3F)]
    pad[43] = ((pad64[43] + 0xF4) & 0xFF)
    lk_2 = pad[(state319[148] & 0x3F)]
    pad[3] = (lk_2 ^ pad64[3])
    st[123] = ((state319[123] + 0xBD) & 0xFF)
    sc_0 = (((((state319[75] * state319[75]) * state319[75]) * 3) + 0x7F) & 0xFF)
    pad[23] = ((pad64[23] + 0xEA) & 0xFF)
    lk_3 = pad[(state319[212] & 0x3F)]
    lk_4 = pad[(state319[108] & 0x3F)]
    st[66] = ((state319[66] + ((table64[20] & 0x9D) + (((lk_3 | lk_4) & 0x62) ^ 0x63))) & 0xFF)
    lk_5 = pad[(state319[247] & 0x3F)]
    lk_6 = pad[(state319[221] & 0x3F)]
    pad[19] = (((lk_6 // 5) * lk_5) & 0xFF)
    sc_1 = ((0x24 - state319[232]) & 0xFF)
    lk_7 = _PREHASH_FIXED_TABLE[(state319[35] & 0x3F)]
    pad[55] = (lk_7 ^ pad64[55])
    lk_1_prod = lk_1 * state319[146]
    lk_8 = pad[(((lk_1_prod ** 3) + 7) & 0x3F)]
    tab[50] = ((table64[50] + (((((lk_8 & table64[47]) & 0x0C) ^ 0xB3) ^ (lk_8 & 0x0C)) ^ (table64[47] & 0x91))) & 0xFF)
    tab[13] = ((state319[133] + (table64[13] + 0x0A)) & 0xFF)
    lk_9 = pad[(state319[69] & 0x3F)]
    lk_10 = pad[(state319[144] & 0x3F)]
    sc_2 = (0x81 - _mux(pad64[36], _maj(pad64[53], state319[82], 0x54), _rol8(0x91, lk_10 & 7) if (lk_10 & 7) else 0)) & 0xFF
    tab[40] = pad64[12]
    lk_11 = _PREHASH_FIXED_TABLE[(state319[144] & 0x3F)]
    lk_12 = _PREHASH_FIXED_TABLE[(state319[149] & 0x3F)]
    st[253] = ((state319[253] + (-(((lk_11 >> 1) & 0x55) ^ ((lk_12 * lk_12) & 0x28)))) & 0xFF)
    lk_13 = pad[((sc_0 + 0x0D) & 0x3F)]
    u_13 = (lk_13 + 0x38) & 0xFF
    tab[30] = ((table64[7] & u_13) & 0x8E) | (u_13 & 0x70) | (table64[7] & 0x40)
    lk_14 = pad[(state319[55] & 0x3F)]
    tab[11] = ((table64[11] + ((((lk_14 ^ 0x0C) & (pad64[12] ^ 0x0C)) ^ 0x0C) // 5)) & 0xFF)
    tab[28] = ((table64[28] + 0x5E) & 0xFF)
    lk_15 = _PREHASH_FIXED_TABLE[(state319[177] & 0x3F)]
    tab[62] = (((lk_13 & lk_15) & 0x4C) ^ 0x22)
    lk_16 = _PREHASH_FIXED_TABLE[(state319[100] & 0x3F)]
    tab[55] = (((-(lk_16 // 5)) + table64[55]) & 0xFF)
    lk_17 = tab[(state319[31] & 0x3F)]
    lk_18 = _PREHASH_FIXED_TABLE[((sc_2 + 0x0B) & 0x3F)]
    pad[23] = (((lk_17 & 0x43) ^ 0x47) ^ (lk_18 & 0xBC))
    tab[30] = (((((state319[75] * state319[75]) * state319[75]) * 3) + 0x0C) & 0xFF)
    pad[0] = ((pad64[0] + 0xEF) & 0xFF)
    lk_19 = _PREHASH_FIXED_TABLE[((sc_1 + 0x0B) & 0x3F)]
    lk_20 = pad[(state319[80] & 0x3F)]
    st[182] = ((lk_19 >> (lk_20 & 7)) ^ (((lk_19 << ((-lk_20) & 7)) & 0xFF) ^ 0x44))
    lk_21 = pad[(state319[110] & 0x3F)]
    lk_22 = _PREHASH_FIXED_TABLE[(lk_21 & 0x3F)]
    pad[16] = ((pad64[16] + (((lk_22 ^ 0x56) & (pad64[32] ^ 0x56)) ^ 0x56)) & 0xFF)
    lk_23 = tab[(state319[6] & 0x3F)]
    pad[53] = ((pad64[47] * pad64[47]) & 0xFF) ^ pad64[53] ^ _maj(lk_23, tab[11], 0xAA)
    lk_24 = pad[(state319[38] & 0x3F)]
    pad[20] = (pad64[20] - _maj(table64[12], _maj(lk_24, table64[20], 0xA2), pad64[33])) & 0xFF
    st[30] = ((state319[60] + 0x7F) & 0xFF)
    lk_25 = tab[(state319[145] & 0x3F)]
    lk_26 = tab[(state319[119] & 0x3F)]
    st[36] = (state319[36] + (lk_26 & 2) + ((lk_25 * 0x31) & 0xFD)) & 0xFF
    sc_3 = ((((sc_0 + 0x8D) & 0x8A) | 0x54) // 3) ^ 0x16
    lk_27 = tab[(sc_3 ^ 0x16) & 0x3F]
    sc_4 = ((((_mux(table64[29], lk_27, state319[244]) & pad[0]) | ((pad[0] ^ 0xFF) & ((state319[12] + 2) & 0xFF))) + 0xD7) & 0xFF)
    lk_28 = pad[((sc_1 + 0x0B) & 0x3F)]
    lk_29 = tab[(state319[142] & 0x3F)]
    lk_30 = _PREHASH_FIXED_TABLE[(lk_29 & 0x3F)]
    pad[47] = (((-_maj(_mux(pad64[47], table64[7], lk_28), lk_30, table64[4])) + pad64[47]) & 0xFF)
    lk_31 = tab[(state319[155] & 0x3F)]
    lk_32 = tab[((sc_0 + 0x0D) & 0x3F)]
    lk_33 = tab[(state319[127] & 0x3F)]
    pad[38] = (((-lk_33) + pad64[38]) & 0xFF)
    st[200] = (
        state319[200]
        + ((((table64[10] & ((state319[248] - lk_9) & 0xFF)) ^ ((lk_1_prod ** 3 + 7) ^ 7)) & 0x91) ^ 0x5E)
        + 0xDB
    ) & 0xFF
    maj_31 = _maj(lk_31, lk_32, table64[51])
    idx_34 = (state319[125] + maj_31) & 0x3F
    lk_34 = tab[idx_34]
    tab[5] = (lk_34 ^ table64[5])
    lk_35 = _PREHASH_FIXED_TABLE[idx_34]
    pad[20] = (pad[20] ^ (((table64[0] ^ 0xFF) & _mux(table64[37], state319[72], table64[47])) | (table64[0] & (((0x67 << (lk_35 & 7)) & 0xFF) ^ (0x67 >> ((-lk_35) & 7))))))
    lk_36 = pad[((sc_4 + 0x29) & 0x3F)]
    tab[3] = (((-lk_36) + table64[3]) & 0xFF)
    lk_37 = _PREHASH_FIXED_TABLE[(state319[210] & 0x3F)]
    st[173] = lk_37
    lk_38 = _PREHASH_FIXED_TABLE[(state319[168] & 0x3F)]
    pad[43] = (((lk_38 * 0x33) & 0xFF) ^ (pad[43] ^ state319[219]))
    st[28] = ((state319[28] + (((((sc_3 & table64[51]) & 0x15) ^ 4) ^ (sc_3 & 5)) ^ (table64[51] & 0x11))) & 0xFF)
    lk_39 = _PREHASH_FIXED_TABLE[(state319[165] & 0x3F)]
    lk_40 = _PREHASH_FIXED_TABLE[((lk_39 >> ((sc_0 & 7) ^ 3)) ^ (lk_39 << ((sc_0 + 5) & 7))) & 0x3F]
    sc_5 = (((lk_40 * 0x17) + 0x62) & 0xFF)
    sc_6 = ((((state319[116] & 0x8B) | 4) // 3) ^ 0xFA)
    sc_7 = (((((state319[116] & 0x8B) | 4) // 3) << 1) & 0x0A)
    lk_41 = _PREHASH_FIXED_TABLE[(state319[120] & 0x3F)]
    lk_42 = pad[(state319[8] & 0x3F)]
    sc_8 = (((lk_41 | lk_42) + 0x85) & 0xFF)
    lk_43 = pad[((sc_1 + 0x0B) & 0x3F)]
    pad[34] = (pad64[34] ^ _maj((lk_43 // 3), pad64[49], state319[27]))
    tab[7] = 0
    lk_44 = pad[(((((lk_19 & 0xAF) | 0x10) * ((lk_19 & 0xAF) | 0x10)) & 0x3F) ^ 0x2F)]
    st[221] = ((lk_44 & 0xEB) * _mux((state319[125] + maj_31) & 0xFF, pad[20], st[253])) & 0xFF
    lk_45 = pad[(state319[70] & 0x3F)]
    sc_9 = (state319[125] + maj_31 + (0x7E - _maj(state319[139] ** 3, lk_45, 0x54))) & 0xFF
    tab[12] = ((table64[12] + (table64[20] * table64[20])) & 0xFF)
    tab[37] = state319[20]
    pad[6] = ((pad64[6] + ((state319[183] & 0x25) | 0x50)) & 0xFF)
    lk_46 = _PREHASH_FIXED_TABLE[(state319[128] & 0x3F)]
    sc_10 = (((pad64[47] ^ 0x6F) + 0x92) & 0xFF)
    sc_11 = (((lk_46 ^ 0xEF) & ((((pad64[47] ^ 0x6F) + 0x91) + (state319[119] + 0xEF)) & 0xFF)) ^ 0xDF)
    sc_12 = ((((lk_46 ^ 0xEF) & ((((pad64[47] ^ 0x6F) + 0x91) + (state319[119] + 0xEF)) & 0xFF)) << 1) & 0xBE)
    lk_47 = _PREHASH_FIXED_TABLE[((sc_4 + 0x29) & 0x3F)]
    st[244] = ((lk_47 * lk_47) // 3) & 0xFF
    lk_48 = _PREHASH_FIXED_TABLE[((sc_8 + 0x3B) & 0x3F)]
    lk_49 = pad[(state319[226] & 0x3F)]
    tab[45] = (table64[45] + _maj(lk_49 * lk_49, lk_48, pad64[22])) & 0xFF
    lk_50 = _PREHASH_FIXED_TABLE[(state319[76] & 0x3F)]
    sc_13 = (lk_50 // 5)
    sc_14 = (((lk_50 // 5) * 0xFE) & 0xFF)
    sc_15 = (((((pad[20] ^ 0xF6) & (pad[41] ^ 0xFF)) << 1) & 0xEE) ^ 0xEC)
    lk_51 = tab[(state319[164] & 0x3F)]
    lk_52 = tab[(state319[186] & 0x3F)]
    lk_53 = tab[((sc_1 + 0x0B) & 0x3F)]
    sc_16 = (((pad[20] ^ 0xF6) & (pad[41] ^ 0xFF)) ^ 1)
    pad[29] = ((lk_51 & 0x25) ^ ((((lk_52 >> (lk_53 & 7)) & 0xDA) ^ ((lk_52 << ((-lk_53) & 7)) & 0xDA)) ^ 5))
    lk_54 = _PREHASH_FIXED_TABLE[(state319[111] & 0x3F)]
    sc_17 = (((lk_54 ^ 0xC0) & (tab[7] ^ 0xC0)) ^ 0xC4)
    sc_18 = (((((lk_54 ^ 0xC0) & (tab[7] ^ 0xC0)) << 1) & 0xF6) ^ 0x7F)
    out[0] = ((out[0] + (((lk_19 * lk_19) * 0x58) + ((((((lk_19 & 0xAF) | 0x10) * ((lk_19 & 0xAF) | 0x10)) ^ 0x6F) * 0x59) + 0x58))) & 0xFF)
    out[1] = ((out[1] + (sc_8 + 0x7B)) & 0xFF)
    out[2] = ((out[2] + (sc_10 + 0xEE)) & 0xFF)
    out[3] = ((out[3] + 0xEF) & 0xFF)
    out[4] = ((out[4] + ((sc_5 * 0xA7) + 0x12)) & 0xFF)
    out[5] = ((out[5] + (sc_1 + 0xCB)) & 0xFF)
    out[6] = ((out[6] + 0xEF) & 0xFF)
    out[7] = ((out[7] + (sc_9 + 0x82)) & 0xFF)
    out[8] = ((out[8] + 0x54) & 0xFF)
    out[9] = ((out[9] + (sc_6 + (0x5A - sc_7))) & 0xFF)
    out[10] = ((out[10] + 0x54) & 0xFF)
    out[11] = ((out[11] + 0x54) & 0xFF)
    out[12] = ((out[12] + 0x54) & 0xFF)
    out[13] = ((out[13] + 0x54) & 0xFF)
    out[14] = ((out[14] + 0x54) & 0xFF)
    out[15] = ((out[15] + 0x54) & 0xFF)
    out[0] = ((out[0] + 0x0C) & 0xFF)
    out[1] = ((out[1] + (sc_3 ^ 0x16)) & 0xFF)
    out[2] = ((out[2] + (sc_2 + 0x8B)) & 0xFF)
    out[3] = ((out[3] + 0x0C) & 0xFF)
    out[4] = ((out[4] + (sc_0 + 0x8D)) & 0xFF)
    out[5] = ((out[5] + (sc_13 + (sc_14 + (sc_15 + (sc_16 + 0x15))))) & 0xFF)
    out[6] = ((out[6] + 0x0C) & 0xFF)
    out[7] = ((out[7] + (sc_4 + 0x29)) & 0xFF)
    out[8] = ((out[8] + 0x87) & 0xFF)
    out[9] = ((out[9] + 0x87) & 0xFF)
    out[10] = ((out[10] + 0x87) & 0xFF)
    out[11] = ((out[11] + 0x87) & 0xFF)
    out[12] = ((out[12] + (sc_11 + (sc_12 + (sc_17 + (sc_18 + 0x1E))))) & 0xFF)
    out[13] = ((out[13] + 0x87) & 0xFF)
    out[14] = ((out[14] + 0x87) & 0xFF)
    out[15] = ((out[15] + 0x87) & 0xFF)
    return bytes(st), bytes(tab), bytes(pad), bytes(out)


def _prehash_mix319(inp: bytes) -> bytearray:
    n = len(inp)
    st = bytearray(inp[i % n] for i in range(319))
    add_end = _MIX319_ADD_END
    for i in range(1276):
        a = st[i % 319]
        b = st[((i - 13) & 0xFFFFFFFF) % 319]
        c = st[((i - 57) & 0xFFFFFFFF) % 319]
        d = st[((i - 155) & 0xFFFFFFFF) % 319]
        st[i % 319] = ((a ^ _rol8(b, 3)) + _rol8(c, 5) + 0x67 - _rol8(d, 7) + add_end) & 0xFF
    return st


def prepare_key_body(hardware: bytes, context: bytes) -> bytes:
    """Derive the 255-byte MD5 body from hardware (6/18/20B) and context (12B)."""
    hw = bytes(hardware)
    ctx = bytes(context)
    if len(hw) not in VALID_HARDWARE_LENGTHS:
        raise ValueError(
            f'hardware must be 6, 18, or 20 bytes, got {len(hw)}'
        )
    if len(ctx) != CONTEXT_LENGTH:
        raise ValueError(f'context must be {CONTEXT_LENGTH} bytes, got {len(ctx)}')

    body = bytearray(PREHASH_TEMPLATE)
    hlen = len(hw)
    for i in range(hlen):
        body[i] ^= hw[i]
    for i in range(CONTEXT_LENGTH):
        body[hlen + i] ^= ctx[i]
    for i in range(hlen + 8):
        body[i] = (body[i] + K_SCRAMBLE[i]) & 0xFF

    st = _prehash_mix319(bytes(body[: hlen + 20]))
    st2, tab2, pad2, out = _prehash_byte_kernel(bytes(st), PREHASH_TABLE, PREHASH_PAD)

    acc = bytearray(out)
    for i in range(64):
        acc[i & 15] ^= pad2[i]
    for i in range(64):
        acc[i & 15] ^= tab2[i]
    for i in range(319):
        acc[i & 15] ^= st2[i]
    for i in range(256):
        acc[i & 15] ^= (
            _rol8(acc[(i - 7) & 15], 1)
            ^ _rol8(acc[(i - 37) & 15], 6)
            ^ _rol8(acc[(i - 177) & 15], 5)
        )
    body[:16] = acc
    return bytes(body)


def derive_inner_key(dsid: int, hardware: bytes, context: bytes) -> bytes:
    """Derive the 16-byte AES-128-CBC inner key for a 00040004 kbsync packet."""
    dsid_int = int(dsid)
    if dsid_int <= 0 or dsid_int >= (1 << 64):
        raise ValueError(f'dsid must be a positive 64-bit integer, got {dsid_int}')
    body = prepare_key_body(hardware, context)
    digest = hashlib.md5(struct.pack('>Q', dsid_int) + body).digest()
    masked = bytes(a ^ b for a, b in zip(digest, POSTHASH_INPUT_MASK))
    return _aes_ecb_encrypt(POSTHASH_KEY, masked)


def derive_mac_key(inner_key: bytes) -> bytes:
    """Derive the 16-byte HMAC-SHA1 key from inner_key."""
    if len(inner_key) != 16:
        raise ValueError(f'inner_key must be 16 bytes, got {len(inner_key)}')
    return bytes(a ^ b for a, b in zip(inner_key, MAC_KEY_MASK))


def derive_keys(dsid: int, hardware: bytes, context: bytes) -> tuple[bytes, bytes]:
    """Return (inner_key, mac_key) for the given (dsid, hardware, context)."""
    inner_key = derive_inner_key(dsid, hardware, context)
    return inner_key, derive_mac_key(inner_key)


def build_inner_plaintext(
    *,
    tx_type: int = 1,
    rand1: Optional[int] = None,
    rand52: Optional[int] = None,
    nonce31: Optional[int] = None,
    payload48: Optional[bytes] = None,
    trailer16: Optional[bytes] = None,
) -> bytes:
    """Construct the 128-byte inner record plaintext for a 00040004 kbsync packet."""
    r1 = int.from_bytes(os.urandom(4), 'big') if rand1 is None else int(rand1)
    r52 = int.from_bytes(os.urandom(4), 'big') if rand52 is None else int(rand52)
    u31 = (
        int.from_bytes(os.urandom(4), 'big') & 0x7FFFFFFF
        if nonce31 is None
        else int(nonce31) & 0x7FFFFFFF
    )
    p48 = sample_nonzero(48) if payload48 is None else bytes(payload48)
    t16 = sample_nonzero(16) if trailer16 is None else bytes(trailer16)
    if len(p48) != 48:
        raise ValueError(f'payload48 must be 48 bytes, got {len(p48)}')
    if len(t16) != 16:
        raise ValueError(f'trailer16 must be 16 bytes, got {len(t16)}')

    buf = bytearray(INNER_LENGTH)
    struct.pack_into(
        '>IH8sHHHII',
        buf,
        0,
        0x00000069,
        0x0149,
        b'\x00' * 8,
        0x0042,
        0x0006,
        0x0004,
        int(tx_type) & 0xFFFFFFFF,
        0x00000041,
    )
    buf[28] = 0x01
    struct.pack_into(
        '>IIII',
        buf,
        29,
        padded_integer(1, r1),
        FIXED_RECORD_MAGIC,
        padded_integer(52, r52),
        u31,
    )
    buf[45:93] = p48
    buf[93:109] = t16
    return bytes(buf)


def assemble_packet(dsid: int, hardware: bytes, context: bytes, plaintext128: bytes) -> bytes:
    """Encrypt 128B plaintext and assemble the 164B 00040004 kbsync packet."""
    if len(plaintext128) != INNER_LENGTH:
        raise ValueError(f'plaintext128 must be {INNER_LENGTH} bytes, got {len(plaintext128)}')
    inner_key, mac_key = derive_keys(dsid, hardware, context)
    ciphertext = _aes_cbc_encrypt(inner_key, PACKET_IV, plaintext128)
    body = KBSYNC_HEADER + bytes(context) + ciphertext
    mac = hmac.new(mac_key, body, hashlib.sha1).digest()
    return body + mac


def generate_kbsync(
    dsid: int,
    hardware: bytes,
    *,
    context: Optional[bytes] = None,
    tx_type: int = 1,
    rand1: Optional[int] = None,
    rand52: Optional[int] = None,
    nonce31: Optional[int] = None,
    payload48: Optional[bytes] = None,
    trailer16: Optional[bytes] = None,
) -> bytes:
    """Generate a fresh 164-byte 00040004 kbsync packet."""
    ctx = sample_nonzero(CONTEXT_LENGTH) if context is None else bytes(context)
    pt128 = build_inner_plaintext(
        tx_type=tx_type,
        rand1=rand1,
        rand52=rand52,
        nonce31=nonce31,
        payload48=payload48,
        trailer16=trailer16,
    )
    return assemble_packet(dsid, hardware, ctx, pt128)


def generate_kbsync_for_guid(dsid: int, guid: str, **kwargs) -> bytes:
    """Convenience wrapper that extracts hardware bytes from guid and generates kbsync."""
    return generate_kbsync(dsid, hardware_from_guid(guid), **kwargs)


def verify_kbsync(packet: bytes, dsid: int, hardware: bytes) -> bool:
    """Verify header, length, and 20-byte HMAC-SHA1 MAC of a 164B 00040004 kbsync packet."""
    pkt = bytes(packet)
    if len(pkt) != KBSYNC_LENGTH or pkt[:4] != KBSYNC_HEADER:
        return False
    _, mac_key = derive_keys(dsid, hardware, pkt[4:16])
    expected = hmac.new(mac_key, pkt[:144], hashlib.sha1).digest()
    return hmac.compare_digest(pkt[144:164], expected)


def decrypt_kbsync(packet: bytes, dsid: int, hardware: bytes) -> dict:
    """Verify MAC and decrypt a 164B 00040004 kbsync packet into parsed fields."""
    pkt = bytes(packet)
    if len(pkt) != KBSYNC_LENGTH:
        raise ValueError(f'expected {KBSYNC_LENGTH}B kbsync packet, got {len(pkt)}B')
    if pkt[:4] != KBSYNC_HEADER:
        raise ValueError(f'unexpected kbsync header: {pkt[:4].hex()}')
    context = pkt[4:16]
    inner_key, mac_key = derive_keys(dsid, hardware, context)
    expected_mac = hmac.new(mac_key, pkt[:144], hashlib.sha1).digest()
    if not hmac.compare_digest(pkt[144:164], expected_mac):
        raise ValueError('kbsync HMAC-SHA1 verification failed')
    pt = _aes_cbc_decrypt(inner_key, PACKET_IV, pkt[16:144])
    rec_len, magic_hi, zero8, field_42, tlv_tag, tlv_len, tx_type, sub_len = struct.unpack_from(
        '>IH8sHHHII', pt, 0
    )
    w1, fixed_magic, w52, nonce31 = struct.unpack_from('>IIII', pt, 29)
    p1_val, p1_rand = decode_padded_integer(w1)
    p52_val, p52_rand = decode_padded_integer(w52)
    return {
        'header': pkt[:4],
        'context': context,
        'inner_key': inner_key,
        'mac_key': mac_key,
        'record_length': rec_len,
        'magic_hi': magic_hi,
        'zero8': zero8,
        'field_42': field_42,
        'tlv_tag': tlv_tag,
        'tlv_len': tlv_len,
        'tx_type': tx_type,
        'sub_len': sub_len,
        'sub_version': pt[28],
        'padded_1_val': p1_val,
        'padded_1_rand': p1_rand,
        'fixed_magic': fixed_magic,
        'padded_52_val': p52_val,
        'padded_52_rand': p52_rand,
        'nonce31': nonce31,
        'payload48': pt[45:93],
        'trailer16': pt[93:109],
        'padding19': pt[109:128],
        'plaintext128': pt,
    }
