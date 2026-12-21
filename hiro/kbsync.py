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

_AFF_ENC = bytes((0x17 * i + 0x62) & 0xFF for i in range(256))
_AFF_DEC = bytes(((i - 0x62) * 0xA7) & 0xFF for i in range(256))
_MIX319_ADD_END = ((-0x41) * 0xA7) & 0xFF


def _rol8(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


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
    m = bytearray(bytes.fromhex('0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b605000000000000b405000000000000b30500000000000070050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b0050000000000000000000000000000d005000000000000cd050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d205000000000000c605000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d105000000000000c705000000000000c005000000000000be050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c3050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000400d00000000000000000000000000000000000000000000bc050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c40500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000df05000000000000000000000000000000000000000000000000000000000000e105000000000000d905000000000000d605000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000db05000000000000d405000000000000400d000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e50500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e705000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018160000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002198f57b1fce078b7487e5af85e38ba5488e3b9f898378af44b469b2a0692768929c0854cbbbee7067b38984370aace4ef5b4b5d99bf0ec04f321deb1cf6d7bdbac14812'))
    _enc = _AFF_ENC
    m[0x70:0x1af] = bytes(_enc[x] for x in state319)
    m[0x570:0x5b0] = bytes(_enc[x] for x in table64)
    m[0x5b0:0x5f0] = bytes(_enc[x] for x in pad64)
    def u4(a): return m[a] | (m[a+1]<<8) | (m[a+2]<<16) | (m[a+3]<<24)
    def u8(a): return int.from_bytes(m[a:a+8], "little")
    def w4(a, v): m[a:a+4] = (v & 0xffffffff).to_bytes(4, "little")
    def w8(a, v): m[a:a+8] = (v & 0xffffffffffffffff).to_bytes(8, "little")
    M32 = 0xffffffff; M64 = 0xffffffffffffffff
    rax = 0; rbx = 0; rcx = 0; rdx = 0; rsi = 0; rdi = 0; rbp = 0x900; rsp = 0; r8 = 0; r9 = 0x70; r10 = 0; r11 = 0xd40; r12 = 0; r13 = 0; r14 = 0; r15 = 0
    rax = (u8(0x538)) & M64; rcx = ((u4((rax))) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&M32) & M32; rax = (rax&~255) | (((rax&255) & (0xbd))&255); rcx = (rcx&~255) | (((rcx&255) + (rcx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0x5a))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x2d))&255)
    rax = (rax&~255) | (((rax&255) | (0x2d))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x5f))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xbe))&255); rax = (rax&~255) | (((rax&255) + (rcx&255))&255)
    rcx = (u8(0x1c0)) & M64; rsi = (u4((rcx))) & M32; rdx = ((rsi&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rcx = ((u4(0x584)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rcx = (rcx&~255) | (((rcx&255) & (rdx&255))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xa0))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x50))&255); rdx = ((rsi&M32) * (0x59)) & M32
    rsi = ((rsi&M32) * (0xffffffb2)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x1a))&255); rsi = (rsi&~255) | (((rsi&255) & (0x26))&255)
    rdx = (rdx&~255) | (((rdx&255) - (rsi&255))&255); rsi = (m[0x77]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rdx = (rdx&~255) | (((rdx&255) ^ (0x13))&255); rdx = (rdx&~255) | (((rdx&255) & (rsi&255))&255)
    rsi = ((rdx + rdx)) & M32; rsi = (rsi&~255) | (((rsi&255) & (0x92))&255); rdx = (rdx&~255) | (((rdx&255) - (rsi&255))&255)
    rdx = (rdx&~255) | (((rdx&255) + (0x49))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x50))&255); rdx = (rdx&~255) | (((rdx&255) ^ (0x49))&255)
    rdx = (rdx&~255) | (((rdx&255) | (rcx&255))&255); rcx = (rdx&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x48))&255)
    rcx = (rcx&~255) | (((rcx&255) + (rax&255))&255); rdx = (rdx&~255) | (((rdx&255) + (rdx&255))&255); rdx = (rdx&~255) | (((rdx&255) & (0x6e))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rax = (rcx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x61))&255)
    m[0x57f] = (rcx&255)&255; rax = (m[0x9b]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rcx = (0x940) & M64; rax = (m[(rax + rcx)]) & M32; r15 = (rcx) & M64
    rcx = ((rax&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) & (0x78))&255)
    rax = ((rax&M32) * (0xffffffb2)) & M32; rax = (rax&~255) | (((rax&255) + (0x1a))&255); rax = (rax&~255) | (((rax&255) | (0x6f))&255)
    rax = (rax&~255) | (((rax&255) + (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x4f))&255); rax = (rax&~255) | (((rax&255) | (0x86))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x48))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x30))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0xf3))&255); rcx = (rcx&~255) | (((rcx&255) + (rax&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x20))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x1f))&255); rax = (rcx&M32) & M32; rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | ((~(rcx&255))&255); rcx = (rcx&~255) | (((rcx&255) | (0x45))&255)
    rcx = (rcx&~255) | (((rcx&255) + (rax&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x5e))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x68))&255)
    rax = (rcx&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255); rax = (u8(0x708)) & M64
    m[(rax)] = (rcx&255)&255; rax = (m[0x5ae]) & M32; rdx = ((rax&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rcx = (rdx&M32) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x87))&255)
    rdx = (rdx&~255) | (((rdx&255) + (rdx&255))&255); rdx = (rdx&~255) | (((rdx&255) & (0xe))&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x7))&255); rdx = ((rax&M32) * (0x59)) & M32; rax = ((rax&M32) * (0xffffffb2)) & M32
    rax = (rax&~255) | (((rax&255) | (0xfd))&255); rax = (rax&~255) | (((rax&255) + (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0xef))&255)
    rdx = ((u4(0xa8)) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rax = (rax&~255) | (((rax&255) ^ (0x1))&255)
    rax = (rax&~255) | (((rax&255) & (rdx&255))&255); rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x5a))&255)
    rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x2d))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x7))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x2d))&255); rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = ((rax + rax)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0xe))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x7))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x7))&255); rax = (rax&255) & M32; rax = ((rax&M32) * (0xab)) & M32
    rax = ((rax&M32) >> ((0x9) & 0x3f)) & M32; rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x30))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x9e))&255); rdx = (u8(0x398)) & M64
    rsi = (m[(rdx)]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (rcx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rax&255))&255); rax = (rsi&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xb0))&255)
    m[(rdx)] = (rcx&255)&255; rax = ((u4(0xa0)) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + r15)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rcx = (rax&M32) & M32; rcx = ((rcx&M32) ^ (0xbb3ee5cd)) & M32; rax = ((rax&M32) & (0xffffffcd)) & M32
    rdx = (m[0x102]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rdx = (rdx&255) & M32; rax = ((rcx + (rax*2))) & M32; rax = ((rax&M32) + (0x44c11a33)) & M32
    rcx = (rdx&M32) & M32; rcx = ((rcx&M32) ^ (0xf6970aff)) & M32; rcx = ((rcx + (rdx*2))) & M32
    rcx = ((rcx&M32) + (0x968f501)) & M32; rcx = ((rcx&M32) * (rax&M32)) & M32; rax = (rcx&M32) & M32
    rax = ((rax&M32) * (rax&M32)) & M32; rdx = (rax&M32) & M32; rdx = ((rdx&M32) ^ (0x57ddfde6)) & M32
    rax = ((rax&M32) & (0xd7ddfde6)) & M32; rax = ((rdx + (rax*2))) & M32; rax = ((rax&M32) + (0xa822021a)) & M32
    rax = ((rax&M32) * (rcx&M32)) & M32; rcx = (rax&M32) & M32; rcx = ((rcx&M32) ^ (0xdb7f6575)) & M32
    rax = ((rax&M32) & (0xdb7f6575)) & M32; rcx = ((rcx + (rax*2))) & M32; rax = ((rcx + rcx)) & M32
    rax = ((rax&M32) + (0x9013624)) & M32; rax = ((rax&M32) & (0x19ad4b0e)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32
    rax = (u8(0x790)) & M64; m[(rax)] = ((m[(rax)]) + (0xec))&255; rcx = ((rcx&M32) + (0x31574099)) & M32
    rsi = (rcx) & M64; w8(0x7a0, (rcx) & M64); rax = ((u4(0x104)) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rax = (m[(rbp + rax + (-0x350))]) & M32; rcx = (u8(0x1c8)) & M64; rdx = (m[(rcx)]) & M32
    rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&~255) | (((rax&255) ^ (rdx&255))&255); rax = (rax&255) & M32
    rdx = ((rax + (rax*2))) & M32; rdx = ((rdx&M32) << ((0x3) & 0x3f)) & M32; rdx = ((rdx&M32) - (rax&M32)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x62))&255); m[(rcx)] = (rdx&255)&255; m[0xeb] = ((m[0xeb]) + (0xfb))&255
    rax = (m[0xbb]) & M32; rcx = ((rax&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&M32) & M32; rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff); rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff)
    rax = (rax&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x7f))&255)
    rax = ((rax&M32) + (rax&M32)) & M32; rax = ((rax + (rax*2))) & M32; rax = (rax&~255) | (((rax&255) + (rcx&255))&255)
    rax = (rax&255) & M32; m[0x87f] = (rax&255)&255; rcx = (u8(0x388)) & M64
    m[(rcx)] = ((m[(rcx)]) + (0x6))&255; r8 = ((rax + (rax*2))) & M32; r8 = ((r8&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((u4(0x144)) * (0xffffffa7)) & M32; r8 = ((r8&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x350))]) & M32
    rcx = ((u4(0xdc)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32
    rcx = ((rcx&M32) & (0x3f)) & M32; rcx = (m[(rbp + rcx + (-0x350))]) & M32; rdx = ((rax&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rax = ((rcx&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&~255) | (((rax&255) | (rdx&255))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x5e))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rcx = ((rax + rax)) & M32; rax = (rax&~255) | (((rax&255) + (0x6f))&255)
    rax = (rax&~255) | (((rax&255) & (0x62))&255); rax = (rax&~255) | (((rax&255) ^ (0x40))&255); rcx = (rcx&~255) | (((rcx&255) + (0xfe))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0x4))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x97))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x37))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x84))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0xd2))&255); rcx = ((u4(0x584)) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rdx = (rcx&M32) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x9d))&255)
    rcx = (rcx&~255) | (((rcx&255) + (rcx&255))&255); rcx = (rcx&~255) | (((rcx&255) & (0x32))&255); rdx = (rdx&~255) | (((rdx&255) - (rcx&255))&255)
    rdx = (rdx&~255) | (((rdx&255) + (0x19))&255); rdx = (rdx&~255) | (((rdx&255) ^ (0x19))&255); rax = (rax&~255) | (((rax&255) ^ (0x50))&255)
    rax = (rax&~255) | (((rax&255) | (rdx&255))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xc))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x6))&255); rax = (rax&~255) | (((rax&255) ^ (0x64))&255)
    rax = (rax&~255) | (((rax&255) + (0x1))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0xf9))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xf2))&255); rdx = (m[0xb2]) & M32
    rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (rcx&255))&255); rdx = (rdx&~255) | (((rdx&255) + (rax&255))&255)
    rax = (rdx&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xa1))&255); m[0xb2] = (rcx&255)&255
    rax = (m[0x167]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rcx = (rcx&~255) | ((m[(rbp + rax + (-0x350))])&255)
    rax = (m[0x14d]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x350))]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) * (0xcd)) & M32; rax = ((rax&M32) >> ((0xa) & 0x3f)) & M32; rdx = ((rax + rax)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x10))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x48))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x48))&255); rcx = (rcx&~255) | (((rcx&255) + (0x9e))&255); rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff)
    rax = (rax&~255) | (((rax&255) + (0x62))&255); rcx = (u8(0x4b0)) & M64; m[(rcx)] = (rax&255)&255
    rax = ((u4(0x158)) * (0x59)) & M32; rax = (rax&~255) | (((rax&255) + (0xdd))&255); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0x35))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x6a))&255)
    rax = (rax&~255) | (((rax&255) + (rcx&255))&255); m[0x87e] = (rax&255)&255; rax = (m[0x93]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + r15)]) & M32; rcx = (u8(0x868)) & M64
    rdx = (m[(rcx)]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&~255) | (((rax&255) ^ (rdx&255))&255)
    rax = (rax&255) & M32; rdx = ((rax + (rax*2))) & M32; rdx = ((rdx&M32) << ((0x3) & 0x3f)) & M32
    rdx = ((rdx&M32) - (rax&M32)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x62))&255); m[(rcx)] = (rdx&255)&255
    rcx = (m[0x59f]) & M32; rax = ((rcx&M32) * (0x59)) & M32; rcx = ((rcx&M32) * (0xffffffb2)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x1a))&255); rcx = (rcx&~255) | (((rcx&255) & (0x30))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x5))&255); rcx = (rsi&M32) & M32; rcx = ((rcx&M32) & (0x3f)) & M32
    rcx = ((rcx) ^ (0x7)) & M64; rcx = (m[(rbp + rcx + (-0x350))]) & M32; rcx = ((rcx&M32) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x2))&255); rcx = (rcx&~255) | (((rcx&255) & (0xc))&255); rdx = ((rcx + rcx)) & M32
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x3c))&255); rcx = (rcx&~255) | (((rcx&255) | (0x91))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x2c))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x2a))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x17))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x17))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x18))&255); rax = (rax&~255) | (((rax&255) & (rcx&255))&255); rcx = ((rax + rax)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x3a))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x1d))&255)
    rax = (rax&~255) | (((rax&255) | (0x22))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x6e))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xe6))&255); rax = (rax&~255) | (((rax&255) ^ (0x22))&255)
    rdx = (m[0x5a2]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (rcx&255))&255)
    rdx = (rdx&~255) | (((rdx&255) + (rax&255))&255); rax = (rdx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xab))&255)
    m[0x5a2] = (rcx&255)&255; rax = (rax&~255) | ((m[0xf5])&255); rax = (rax&~255) | (((rax&255) + (m[0x57d]))&255)
    rax = (rax&~255) | (((rax&255) + (0x84))&255); m[0x57d] = (rax&255)&255; rax = (m[0x57a]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rcx = ((rax + rax)) & M32; rcx = ((rcx&M32) & (0xffffffc8)) & M32; rcx = (-(rcx&M32)) & M32
    rax = ((rax&M32) + (rcx&M32)) & M32; rax = ((rax&M32) + (0x5bac81e4)) & M32; rcx = ((u4(0x168)) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32; rdx = (rcx&M32) & M32
    rdx = ((rdx&M32) ^ (0x679a)) & M32; rcx = ((rcx&M32) & (0xffffff9a)) & M32; rsi = (m[0xb5]) & M32
    rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&255) & M32
    rsi = ((rsi&M32) & (0x3f)) & M32; rsi = (m[(rbp + rsi + (-0x350))]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&255) & M32; rdi = (rsi&M32) & M32
    rdi = ((rdi&M32) ^ (0xbbb1)) & M32; rsi = ((rsi&M32) & (0x4e)) & M32; rsi = ((rsi&M32) + (rsi&M32)) & M32
    rcx = ((rdx + (rcx*2))) & M32; rcx = ((rcx&M32) + (rdi&M32)) & M32; rcx = ((rcx&M32) - (rsi&M32)) & M32
    rcx = ((rcx&M32) + (0xdcb5)) & M32; rax = ((rax&M32) ^ (0x5bac81e4)) & M32; rax = ((rax&M32) & (rcx&M32)) & M32
    rcx = ((rax + rax)) & M32; rcx = ((rcx&M32) & (0x44)) & M32; rcx = (-(rcx&M32)) & M32
    r13 = ((rax + rcx)) & M32; r13 = ((r13&M32) + (0xa2)) & M32; rax = (u8(0x798)) & M64
    rcx = (u4((rax))) & M32; rax = (u8(0x838)) & M64; rbx = (m[(rax)]) & M32
    rdi = (m[0xc2]) & M32; rsi = ((rdi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rax = (rsi&M32) & M32; rax = (rax&~255) | (((rax&255) | (0x54))&255); rdx = ((rsi + rsi)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x10))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0xb8))&255)
    rdx = ((rbx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rax = (rax&~255) | (((rax&255) ^ (0x58))&255)
    rax = (rax&~255) | (((rax&255) & (rdx&255))&255); rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x66))&255)
    rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x33))&255); rsi = (rsi&~255) | (((rsi&255) & (0x54))&255)
    rdi = ((rdi&M32) * (0xffffffb2)) & M32; rdi = (rdi&~255) | (((rdi&255) + (0xda))&255); rdi = (rdi&~255) | (((rdi&255) | (0x77))&255)
    rdi = (rdi&~255) | (((rdi&255) + (rsi&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x47))&255); rax = (rax&~255) | (((rax&255) ^ (0x33))&255)
    rdi = (rdi&~255) | (((rdi&255) ^ (0x46))&255); rdi = (rdi&~255) | (((rdi&255) | (rax&255))&255); rax = ((rdi + rdi)) & M32
    rax = (rax&~255) | (((rax&255) & (0xbc))&255); rdi = (rdi&~255) | (((rdi&255) - (rax&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x5e))&255)
    rdi = (rdi&~255) | (((rdi&255) ^ (0x5e))&255); rax = ((rcx&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&~255) | (((rax&255) & (rdi&255))&255); rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xf2))&255)
    rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x79))&255); rdi = ((rcx&M32) * (0x59)) & M32
    rcx = ((rcx&M32) * (0xffffffb2)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xda))&255); rcx = (rcx&~255) | (((rcx&255) & (0xba))&255)
    rdx = ((u4(0x100)) * (0xffffffa7)) & M32; rdi = (rdi&~255) | (((rdi&255) - (rcx&255))&255); rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    r11 = (rdx&255) & M32; r11 = ((r11&M32) & (0x3f)) & M32; rdx = (m[(rbp + r11 + (-0x350))]) & M32
    rcx = (rcx&~255) | ((0x2)&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) & (0x7))&255)
    rbx = (rbx&~255) | ((0x91)&255); rbx = (rbx&~255) | (((rbx&255) << ((rcx&255) & 0x3f))&255); rdi = (rdi&~255) | (((rdi&255) + (0x4a))&255)
    rsi = (rsi&~255) | ((0x91)&255); rcx = ((rbx + rbx)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xee))&255)
    rbx = (rbx&~255) | (((rbx&255) - (rcx&255))&255); rbx = (rbx&~255) | (((rbx&255) + (0x77))&255); rcx = ((rdx&M32) * (0x59)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x6))&255); rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rsi = (rsi&~255) | (((rsi&255) >> ((rcx&255) & 0x3f))&255)
    rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xdc))&255); rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (0x6e))&255); rsi = (rsi&~255) | (((rsi&255) ^ (rbx&255))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x19))&255)
    rdi = (rdi&~255) | (((rdi&255) ^ (0x5d))&255); rdi = (rdi&~255) | (((rdi&255) & (rsi&255))&255); rcx = ((rdi + rdi)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x36))&255); rdi = (rdi&~255) | (((rdi&255) - (rcx&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x1b))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x79))&255); rdi = (rdi&~255) | (((rdi&255) ^ (0x1b))&255); rdi = (rdi&~255) | (((rdi&255) | (rax&255))&255)
    rax = ((rdi + rdi)) & M32; rdi = (rdi&~255) | (((rdi&255) - (rax&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x81))&255)
    m[0x87d] = (rdi&255)&255; rax = (u8(0x538)) & M64; rax = (rax&~255) | ((m[(rax)])&255)
    m[0x598] = (rax&255)&255; rax = (m[(r11 + r15)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rdi = (rax&M32) & M32; rdi = (rdi&~255) | (((rdi&255) >> ((0x1) & 0x3f))&255)
    rax = (rax&~255) | (((rax&255) & (0x7c))&255); rdi = (rdi&~255) | (((rdi&255) - (rax&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x3e))&255)
    rdi = (rdi&~255) | (((rdi&255) & (0x55))&255); rdi = (rdi&~255) | (((rdi&255) ^ (0x41))&255); rax = ((rdi + rdi)) & M32
    rax = (rax&~255) | (((rax&255) & (0xa))&255); rdi = (rdi&~255) | (((rdi&255) - (rax&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x5))&255)
    rdi = (rdi&~255) | (((rdi&255) ^ (0x60))&255); rax = ((rdi + rdi)) & M32; rax = (rax&~255) | (((rax&255) & (0x62))&255)
    rdi = (rdi&~255) | (((rdi&255) - (rax&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x31))&255); rax = (m[0x105]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + r15)]) & M32; rcx = ((rax&M32) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rax = (rcx&M32) & M32; rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x20))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x10))&255); rax = (rax&~255) | (((rax&255) & (0x2a))&255); rax = (rax&~255) | (((rax&255) ^ (0xa))&255)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x10))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x8))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x64))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x37))&255); rax = (rax&~255) | (((rax&255) ^ (0x35))&255)
    rdi = (rdi&~255) | (((rdi&255) ^ (0x1))&255); rdi = (rdi&~255) | (((rdi&255) | (rax&255))&255); rax = (m[0x16d]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) - (rdi&255))&255); rax = (rax&255) & M32
    rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32
    m[0x16d] = (rcx&255)&255; rax = (m[0x577]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xce))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x8c))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x46))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x46))&255); rax = (rcx&255) & M32
    rcx = (rax&M32) & M32; rcx = ((rcx&M32) & (0x66)) & M32; rcx = ((rcx&M32) + (rcx&M32)) & M32
    rcx = (-(rcx&M32)) & M32; rcx = ((rcx&M32) + (rax&M32)) & M32; rcx = ((rcx&M32) + (0x3a3cc967)) & M32
    rax = (rcx&M32) & M32; rax = (~(rax&M32)) & M32; rax = ((rax&M32) & (0x40)) & M32
    rdx = (rax&M32) & M32; rdx = ((rdx&M32) + (rdx&M32)) & M32; rdx = (-(rdx&M32)) & M32
    rax = ((rax&M32) + (rdx&M32)) & M32; rax = ((rax&M32) + (0x27eee2)) & M32; rax = ((rax&M32) ^ (0x36cf0)) & M32
    rdx = ((rax + rax)) & M32; rdx = ((rdx&M32) & (0x3fc3084)) & M32; rdx = (-(rdx&M32)) & M32
    r11 = ((rax + rdx)) & M32; r11 = ((r11&M32) + (0x1fe1842)) & M32; rax = (rax&~255) | ((m[0x87f])&255)
    rax = (rax&~255) | (((rax&255) + (0x8d))&255); r15 = (rax&255) & M32; rax = (r15&M32) & M32
    rax = ((rax&M32) ^ (0x2df1fedb)) & M32; rdx = (r15&M32) & M32; rdx = ((rdx&M32) & (0xffffffdb)) & M32
    rsi = ((rax + (rdx*2))) & M32; w8(0x890, (rsi) & M64); r12 = ((rax + (rdx*2))) & M32
    r12 = ((r12&M32) + (0x25)) & M32; r12 = ((r12&M32) & (0x3f)) & M32; rax = ((rsi + rsi)) & M32
    rax = ((rax&M32) + (0x4a)) & M32; rax = ((rax&M32) & (0x78)) & M32; r12 = ((r12&M32) - (rax&M32)) & M32
    r12 = ((r12&M32) + (0x3d0941fc)) & M32; r12 = ((r12) ^ (0x3d0941fc)) & M64; rax = (m[(rbp + r12 + (-0x350))]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rbx = (rax&255) & M32
    rdi = (rbx&M32) & M32; rdi = ((rdi&M32) ^ (0xeafb1f6f)) & M32; rax = (rbx&M32) & M32
    rax = ((rax&M32) & (0x6f)) & M32; rdx = ((rdi + (rax*2))) & M32; rdx = ((rdx&M32) + (0x49)) & M32
    rsi = (rdx&M32) & M32; rsi = ((rsi&M32) & (0x70)) & M32; rdx = ((rdx&M32) & (0x40)) & M32
    rdx = ((rdx&M32) + (rdx&M32)) & M32; rsi = ((rsi&M32) - (rdx&M32)) & M32; rsi = ((rsi&M32) + (0x4cb9ebc8)) & M32
    r11 = ((r11&M32) ^ (0x1da9a50)) & M32; rsi = ((rsi&M32) ^ (0x4cb9ebc8)) & M32; rsi = ((rsi&M32) | (r11&M32)) & M32
    rdx = ((rsi + rsi)) & M32; rdx = ((rdx&M32) & (0x88b63af8)) & M32; rdx = (-(rdx&M32)) & M32
    rdx = ((rdx&M32) + (rsi&M32)) & M32; rdx = ((rdx&M32) + (0x445b1d7c)) & M32; rax = ((rdi + (rax*2))) & M32
    rax = ((rax&M32) + (0xc9)) & M32; rcx = ((rcx&M32) ^ (0x2a384967)) & M32; rcx = ((rcx&M32) & (rax&M32)) & M32
    rax = ((rcx + rcx)) & M32; rax = ((rax&M32) & (0x502293f0)) & M32; rax = (-(rax&M32)) & M32
    rax = ((rax&M32) + (rcx&M32)) & M32; rax = ((rax&M32) + (0x2c1149f8)) & M32; rdx = ((rdx&M32) ^ (0x445b1d7c)) & M32
    rax = ((rax&M32) ^ (0x2c1149f8)) & M32; rax = ((rax&M32) | (rdx&M32)) & M32; rcx = (rax&M32) & M32
    rcx = ((rcx&M32) & (0x55)) & M32; rcx = ((rcx&M32) + (rcx&M32)) & M32; rax = ((rax&M32) - (rcx&M32)) & M32
    rax = (rax&~255) | (((rax&255) + (0xd5))&255); rax = (rax&~255) | (((rax&255) ^ (0xd5))&255); rax = (rax&255) & M32
    rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x62))&255); m[0x58e] = (rcx&255)&255; rax = (m[0xa7]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x350))]) & M32; rcx = (u8(0x538)) & M64
    rcx = (m[(rcx)]) & M32; rsi = ((rax&M32) * (0xffffffa7)) & M32; rax = ((rsi + (0x2))) & M32
    rcx = ((rcx&M32) * (0xffffffa7)) & M32; rdx = ((rcx + (0x2))) & M32; rdx = (rdx&~255) | (((rdx&255) | (rax&255))&255)
    rax = (rax&~255) | ((0x5)&255); rax = (rax&~255) | (((rax&255) - (rsi&255))&255); rdi = (rdi&~255) | ((0x5)&255)
    rdi = (rdi&~255) | (((rdi&255) - (rcx&255))&255); rdi = (rdi&~255) | (((rdi&255) & (rax&255))&255); r8 = (r8&~255) | (((r8&255) + (0xd))&255)
    rdi = (rdi&~255) | (((rdi&255) + (rdi&255))&255); rdi = (rdi&~255) | (((rdi&255) | (0x7))&255); rdi = (rdi&~255) | (((rdi&255) + (rdx&255))&255)
    rdi = (rdi&~255) | (((rdi&255) + (0x5))&255); rdi = (rdi&~255) | (((rdi&255) & (0xc))&255); rax = ((rdi + rdi)) & M32
    rax = (rax&~255) | (((rax&255) - (rdi&255))&255); rax = (rax&~255) | (((rax&255) + (0x51))&255); rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) & (rsi&255))&255); rdx = ((rcx + rcx)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x36))&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x1b))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x55))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x1b))&255); rcx = (rcx&~255) | (((rcx&255) | (rax&255))&255)
    rax = ((rcx + rcx)) & M32; rax = (rax&~255) | (((rax&255) & (0xb8))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x5c))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x5c))&255); rax = (rcx&255) & M32
    rax = ((rax&M32) * (0xcd)) & M32; rax = ((rax&M32) >> ((0xa) & 0x3f)) & M32; rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0xbb))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x76))&255)
    rdx = (m[0x57b]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (rcx&255))&255)
    rdx = (rdx&~255) | (((rdx&255) + (rax&255))&255); rax = (rdx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x33))&255)
    m[0x57b] = (rcx&255)&255; m[0x58c] = ((m[0x58c]) + (0x72))&255; rax = (m[0x121]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rdx = (0x940) & M64; rax = (m[(rax + rdx)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x4c))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x10))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x39))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x39))&255)
    rbx = (rbx&~255) | (((rbx&255) & (rcx&255))&255); rax = ((rbx + rbx)) & M32; rax = (rax&~255) | (((rax&255) & (0xd0))&255)
    rbx = (rbx&~255) | (((rbx&255) - (rax&255))&255); rbx = (rbx&~255) | (((rbx&255) + (0x68))&255); rbx = (rbx&~255) | (((rbx&255) | (0x22))&255)
    rbx = (rbx&~255) | (((rbx&255) ^ (0x48))&255); rax = (rbx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255)
    rax = ((u4(0xd4)) * (0xffffffa7)) & M32; m[0x5ae] = (rcx&255)&255; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + rdx)]) & M32
    rsi = (rdx) & M64; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) * (0xcd)) & M32; rax = ((rax&M32) >> ((0xa) & 0x3f)) & M32
    rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0xeb))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255)
    rax = (rax&~255) | (((rax&255) & (0x28))&255); rdx = (m[0x5a7]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (rcx&255))&255); rdx = (rdx&~255) | (((rdx&255) - (rax&255))&255); rax = (rdx&255) & M32
    rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0xe3))&255); m[0x5a7] = (rcx&255)&255; rax = (m[0x8f]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x390))]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x43))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x82))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x61))&255); rax = (rax&~255) | ((m[0x87d])&255); rax = (rax&~255) | (((rax&255) + (0xb))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + rsi)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rdx = (rax&M32) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0xbc))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x78))&255)
    rdx = (rdx&~255) | (((rdx&255) - (rax&255))&255); rdx = (rdx&~255) | (((rdx&255) + (0x3d))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x61))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0x3d))&255); rdx = (rdx&~255) | (((rdx&255) | (rcx&255))&255); rax = ((rdx + rdx)) & M32
    rax = (rax&~255) | (((rax&255) & (0xfa))&255); rdx = (rdx&~255) | (((rdx&255) - (rax&255))&255); rdx = (rdx&~255) | (((rdx&255) + (0x7d))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0x3a))&255); rax = (rdx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255)
    rax = (u8(0x388)) & M64; m[(rax)] = (rcx&255)&255; m[0x58e] = (r8&255)&255
    rax = (u8(0x258)) & M64; m[(rax)] = ((m[(rax)]) + (0x79))&255; rax = (rax&~255) | ((m[0x87e])&255)
    rax = (rax&~255) | (((rax&255) + (0xb))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x3f))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x30))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x58))&255); rax = (rcx&255) & M32; rax = ((rax) ^ (0x58)) & M64
    rcx = (m[(rax + rsi)]) & M32; r8 = (rsi) & M64; r11 = (rax) & M64
    w8(0x7e0, (rax) & M64); rax = ((rcx&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rdx = (rax&M32) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xaf))&255); rcx = ((rcx&M32) * (0xffffffb2)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x5a))&255); rcx = (rcx&~255) | (((rcx&255) | (0xa3))&255); rcx = (rcx&~255) | (((rcx&255) + (rdx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x3f))&255); rbx = (rcx&M32) & M32; rbx = (rbx&~255) | (((rbx&255) | (0x10))&255)
    rbx = (rbx&~255) | (((rbx&255) ^ (0x2e))&255); rcx = (rcx&~255) | (((rcx&255) | (0x7e))&255); rdx = (rbx&M32) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x13))&255); rdx = (rdx&~255) | (((rdx&255) ^ (rcx&255))&255); rdx = (rdx&~255) | (((rdx&255) + (rdx&255))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0x23))&255); rdx = (rdx&~255) | (((rdx&255) + (rbx&255))&255); rdx = (rdx&~255) | (((rdx&255) + (0x3))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0x2))&255); rcx = (rdx&255) & M32; rdx = (rcx&M32) & M32
    rdx = ((rdx&M32) ^ (0xedaee69d)) & M32; rcx = ((rcx&M32) & (0xffffff9d)) & M32; rdx = ((rdx + (rcx*2))) & M32
    rdx = ((rdx&M32) + (0x12511963)) & M32; rdx = ((rdx&M32) * (rdx&M32)) & M32; rdi = (rdx&M32) & M32
    rdi = ((rdi&M32) & (0x40)) & M32; rdi = ((rdi&M32) + (rdi&M32)) & M32; rdi = (-(rdi&M32)) & M32
    rcx = ((u4(0xc0)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32
    rcx = ((rcx&M32) & (0x3f)) & M32; rbx = (m[(rbp + rcx + (-0x350))]) & M32; rcx = (rcx&~255) | ((0x2)&255)
    rcx = (rcx&~255) | (((rcx&255) - (rbx&255))&255); rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rsi = (rax&M32) & M32
    rsi = (rsi&~255) | (((rsi&255) >> ((rcx&255) & 0x3f))&255); rcx = ((rdx + rdi)) & M32; rcx = ((rcx&M32) + (0x40)) & M32
    w4(0x718, (rcx&M32) & M32); rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x10))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x8))&255); rcx = ((rbx&M32) * (0x59)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0xee))&255); rdx = (rcx&M32) & M32; rdx = (rdx&~255) | (((rdx&255) ^ (0x5))&255)
    rcx = (rcx&~255) | (((rcx&255) + (rcx&255))&255); rcx = (rcx&~255) | (((rcx&255) & (0x2))&255); rcx = (rcx&~255) | (((rcx&255) + (rdx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x3))&255); rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rax = (rax&~255) | (((rax&255) << ((rcx&255) & 0x3f))&255)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x88))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x44))&255); rax = (rax&~255) | (((rax&255) ^ (rsi&255))&255); rax = (rax&~255) | (((rax&255) ^ (0x8))&255)
    rax = (rax&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255); m[0x126] = (rcx&255)&255
    rax = (m[0xde]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x350))]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + r8)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) | (0x56))&255)
    rdx = ((rax + rax)) & M32; rbx = (rdx&M32) & M32; rbx = (rbx&~255) | (((rbx&255) & (0x42))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rbx&255))&255); rsi = (u8(0x268)) & M64; rsi = ((u4((rsi))) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0xdd))&255); rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x65))&255)
    rcx = (rcx&~255) | (((rcx&255) & (rsi&255))&255); rsi = ((rcx + rcx)) & M32; rsi = (rsi&~255) | (((rsi&255) & (0x76))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rsi&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x3b))&255); rax = (rax&~255) | (((rax&255) & (0x56))&255)
    rdx = (rdx&~255) | (((rdx&255) & (0x28))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x34))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x3b))&255); rax = (rax&~255) | (((rax&255) ^ (0x34))&255); rax = (rax&~255) | (((rax&255) | (rcx&255))&255)
    rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0xfb))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255)
    rdx = (u8(0x390)) & M64; rsi = ((u4((rdx))) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) & (0xf6))&255)
    rsi = (rsi&~255) | (((rsi&255) + (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (rax&255))&255); rax = (rsi&255) & M32
    rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x73))&255); m[(rdx)] = (rcx&255)&255; rax = (u8(0x6e0)) & M64
    rax = (m[(rax)]) & M32; rcx = ((rax&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&M32) & M32; rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff); rcx = ((rax + rax)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x38))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rcx = (m[0x76]) & M32
    rcx = ((rcx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32
    rcx = ((rcx&M32) & (0x3f)) & M32; rcx = (m[(rbp + rcx + (-0x390))]) & M32; rcx = ((rcx&M32) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rsi = (rcx&M32) & M32; rsi = (rsi&~255) | (((rsi&255) | (0xaa))&255)
    rdx = ((rcx + rcx)) & M32; rbx = (rdx&M32) & M32; rbx = (rbx&~255) | (((rbx&255) & (0x22))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rbx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0xe9))&255); rdi = (m[0x57b]) & M32
    rdi = ((rdi&M32) * (0xffffffa7)) & M32; rdi = (rdi&~255) | (((rdi&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x39))&255)
    rsi = (rsi&~255) | (((rsi&255) & (rdi&255))&255); rdi = ((rsi + rsi)) & M32; rdi = (rdi&~255) | (((rdi&255) & (0x4a))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rdi&255))&255); rax = (rax&~255) | (((rax&255) + (0x1c))&255); rsi = (rsi&~255) | (((rsi&255) + (0x25))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0xaa))&255); rdx = (rdx&~255) | (((rdx&255) & (0x50))&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x3c))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x25))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x3c))&255)
    rcx = (rcx&~255) | (((rcx&255) | (rsi&255))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xae))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x57))&255); rdx = (u8(0x838)) & M64
    rsi = (m[(rdx)]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (rax&255))&255); rsi = (rsi&~255) | (((rsi&255) ^ (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x4b))&255)
    rax = (rsi&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255); m[(rdx)] = (rcx&255)&255
    rax = (m[0x96]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x350))]) & M32
    rsi = ((rax&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rax = ((u4(0x584)) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) | (rsi&255))&255)
    rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x6))&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x3))&255); rcx = (rcx&~255) | (((rcx&255) & (0xa2))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x20))&255)
    rdx = ((rcx + rcx)) & M32; rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x6e))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x8))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x1c))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0xf))&255); rax = (rax&~255) | (((rax&255) & (rsi&255))&255)
    rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x50))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x28))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x4b))&255); rax = (rax&~255) | (((rax&255) ^ (0x28))&255)
    rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x34))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x1a))&255); rsi = ((u4(0x57c)) * (0xffffffa7)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rax = (rax&~255) | (((rax&255) ^ (0x1a))&255); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) | (rsi&255))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x82))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rdx = (u8(0x380)) & M64; rdx = (m[(rdx)]) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x41))&255); rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x41))&255); rcx = (rcx&~255) | (((rcx&255) & (rdx&255))&255); rdx = ((rcx + rcx)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x1c))&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0xe))&255)
    rax = (rax&~255) | (((rax&255) & (rsi&255))&255); rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x5a))&255)
    rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x2d))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0xe))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x2d))&255); rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0x21))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xbc))&255)
    rdx = (u8(0x608)) & M64; rsi = ((u4((rdx))) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (rcx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rax&255))&255); rax = (rsi&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x9))&255)
    m[(rdx)] = (rcx&255)&255; rax = (rax&~255) | ((m[0xac])&255); rax = (rax&~255) | (((rax&255) + (0x69))&255)
    m[0x8e] = (rax&255)&255; rax = (m[0x101]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rcx = (m[(rbp + rax + (-0x390))]) & M32; rax = ((rcx + (rcx*8))) & M32; rax = (-(rax&M32)) & M32
    rcx = ((rcx&M32) + (rcx&M32)) & M32; rcx = ((rcx + (rcx*8))) & M32; rcx = (-(rcx&M32)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x4))&255); rcx = (rcx&~255) | (((rcx&255) & (0x12))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x7b))&255); rax = (rax&~255) | (((rax&255) & (0xfd))&255); rax = (rax&~255) | (((rax&255) ^ (0x91))&255)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x2))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x3))&255); rax = (rax&~255) | (((rax&255) ^ (0x1))&255); rcx = ((rax + rax)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x3a))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x9d))&255)
    rcx = (m[0xe7]) & M32; rcx = ((rcx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rcx = (rcx&255) & M32; rcx = ((rcx&M32) & (0x3f)) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    rdx = (rdx&~255) | (((rdx&255) - (m[(rbp + rcx + (-0x390))]))&255); rdx = (rdx&~255) | (((rdx&255) & (0x2))&255); rcx = (rdx&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0x2))&255); rsi = ((rcx + (0x35))) & M32; rsi = (rsi&~255) | (((rsi&255) ^ (rdx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (rsi&255))&255); rsi = (rsi&~255) | (((rsi&255) + (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0xa3))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x7))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x11))&255); rsi = (rsi&~255) | (((rsi&255) | (rax&255))&255)
    rax = (rsi&M32) & M32; rax = (rax&~255) | (((rax&255) ^ (0xfe))&255); rsi = (rsi&~255) | (((rsi&255) + (rsi&255))&255)
    rsi = (rsi&~255) | (((rsi&255) & (0xfc))&255); rcx = ((u4(0x94)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (rax&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (rsi&255))&255); rax = (rcx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x2e))&255)
    m[0x94] = (rcx&255)&255; rax = (r15&M32) & M32; rax = (rax&~255) | (((rax&255) & (0x8a))&255)
    r15 = (r15&~255) | (((r15&255) + (r15&255))&255); r15 = (r15&~255) | (((r15&255) & (0x10))&255); rax = (rax&~255) | (((rax&255) - (r15&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x1d))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) | (0x54))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x9))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x44))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x57))&255); rax = (rax&~255) | (((rax&255) + (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x78))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x77))&255); rax = (rax&255) & M32; rax = ((rax&M32) * (0xab)) & M32
    rax = ((rax&M32) >> ((0x9) & 0x3f)) & M32; rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x2c))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x16))&255); m[0x87c] = (rax&255)&255
    rcx = (u8(0x258)) & M64; rcx = (u4((rcx))) & M32; rdx = (m[0x58d]) & M32
    rax = (rax&~255) | (((rax&255) & (0x3f))&255); rax = (rax&255) & M32; rax = ((rax) ^ (0x16)) & M64
    rax = (m[(rbp + rax + (-0x390))]) & M32; rdi = ((rdx&M32) * (0xffffffa7)) & M32; rdi = (rdi&~255) | (((rdi&255) + (0x12))&255)
    rsi = ((rax&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) & (rdi&255))&255)
    rax = ((rsi + rsi)) & M32; rax = (rax&~255) | (((rax&255) & (0x7c))&255); rsi = (rsi&~255) | (((rsi&255) - (rax&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (0x3e))&255); rax = ((rdx&M32) * (0x59)) & M32; rdx = ((rdx&M32) * (0xffffffb2)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x5a))&255); rdx = (rdx&~255) | (((rdx&255) & (0x6a))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x22))&255); rdx = ((u4(0x164)) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x35))&255); rax = (rax&~255) | (((rax&255) & (rdx&255))&255); rdx = ((rax + rax)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x82))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x41))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0x3e))&255); rax = (rax&~255) | (((rax&255) ^ (0x41))&255); rax = (rax&~255) | (((rax&255) | (rsi&255))&255)
    rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xec))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x76))&255); rdx = ((rcx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x76))&255); rax = (rax&~255) | (((rax&255) & (rdx&255))&255); rdx = ((rax + rax)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x3a))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rax = (rax&~255) | (((rax&255) + (0x1d))&255)
    rsi = ((rcx&M32) * (0x59)) & M32; rcx = ((rcx&M32) * (0xffffffb2)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x1a))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0x3c))&255); rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0xb))&255)
    rcx = ((u4(0x7c)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x14))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x1e))&255)
    rsi = (rsi&~255) | (((rsi&255) & (rcx&255))&255); rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xc8))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x64))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x64))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x1d))&255); rax = (rax&~255) | (((rax&255) | (rsi&255))&255); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0xd7))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xae))&255)
    rax = (rax&~255) | (((rax&255) + (rcx&255))&255); m[0x87b] = (rax&255)&255; r15 = (u8(0x6e0)) & M64
    rax = (m[(r15)]) & M32; rcx = ((rax&M32) * (0xffffffa7)) & M32; rax = ((rcx + (0x12))) & M32
    rax = (rax&255) & M32; rdx = ((rax + rax)) & M32; rdx = ((rdx&M32) & (0xffffffa8)) & M32
    rdx = (-(rdx&M32)) & M32; rsi = ((rax + rdx)) & M32; rsi = ((rsi&M32) + (0x112d4)) & M32
    rdx = (m[0x577]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rdx = (rdx&~255) | (((rdx&255) & (rax&255))&255); rax = (rax&~255) | (((rax&255) ^ (0xef))&255); r8 = ((rax + rax)) & M32
    r8 = (r8&~255) | (((r8&255) & (0x80))&255); r8 = (r8&~255) | (((r8&255) + (rax&255))&255); rax = ((rdx + rdx)) & M32
    rax = (rax&~255) | (((rax&255) & (0x46))&255); rdx = (rdx&~255) | (((rdx&255) - (rax&255))&255); rdx = (rdx&~255) | (((rdx&255) + (0x23))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0x23))&255); rax = (rdx&255) & M32; rdx = ((rax + rax)) & M32
    rdx = ((rdx&M32) & (0x14a)) & M32; rdx = (-(rdx&M32)) & M32; rax = ((rax&M32) + (rdx&M32)) & M32
    rax = ((rax&M32) + (0x2b2085a5)) & M32; rdx = (m[(rbp + r11 + (-0x350))]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rdx = (rdx&255) & M32; rdi = (rdx&M32) & M32
    rdi = ((rdi&M32) & (0x4c)) & M32; rdi = ((rdi&M32) + (rdi&M32)) & M32; rdi = (-(rdi&M32)) & M32
    rdx = ((rdx&M32) + (rdi&M32)) & M32; rdx = ((rdx&M32) + (0x7a4c)) & M32; rsi = ((rsi&M32) ^ (0xed2b)) & M32
    rdx = ((rdx&M32) ^ (0x7a4c)) & M32; rdx = ((rdx&M32) & (rsi&M32)) & M32; rsi = ((rdx + rdx)) & M32
    rsi = ((rsi&M32) & (0xc62416ea)) & M32; rsi = (-(rsi&M32)) & M32; rdx = ((rdx&M32) + (rsi&M32)) & M32
    rdx = ((rdx&M32) + (0x63120b75)) & M32; rdx = ((rdx&M32) ^ (0x63120b75)) & M32; rax = ((rax&M32) ^ (0x2b2085a5)) & M32
    rax = ((rax&M32) | (rdx&M32)) & M32; rdx = ((rax + rax)) & M32; rdx = ((rdx&M32) & (0x7e957e5a)) & M32
    rdx = (-(rdx&M32)) & M32; rdi = ((rax + rdx)) & M32; rdi = ((rdi&M32) + (0x3f4abf2d)) & M32
    rax = ((u4(0x574)) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); r11 = (rax&255) & M32
    rax = (r11&M32) & M32; rax = ((rax&M32) & (0x48)) & M32; rax = ((rax&M32) + (rax&M32)) & M32
    rax = (-(rax&M32)) & M32; rax = ((rax&M32) + (r11&M32)) & M32; rax = ((rax&M32) + (0x56cd348)) & M32
    rdx = (rdi&M32) & M32; rdx = ((rdx&M32) ^ (0x1f2d)) & M32; rax = ((rax&M32) ^ (0x56cd348)) & M32
    rax = ((rax&M32) & (rdx&M32)) & M32; rdx = ((rax + rax)) & M32; rdx = ((rdx&M32) & (0x69b5355e)) & M32
    rdx = (-(rdx&M32)) & M32; rsi = ((rax + rdx)) & M32; rsi = ((rsi&M32) + (0x34da9aaf)) & M32
    rax = (m[0xfe]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x390))]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rdx = (0x940) & M64; rax = (m[(rax + rdx)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rdx = (rax&255) & M32
    rax = ((rdx + rdx)) & M32; rax = ((rax&M32) & (0x166)) & M32; rax = (-(rax&M32)) & M32
    rax = ((rax&M32) + (rdx&M32)) & M32; rax = ((rax&M32) + (0x3669aeb3)) & M32; rdx = (rdx&~255) | (((rdx&255) & (r11&255))&255)
    rbx = ((rdx + rdx)) & M32; rbx = (rbx&~255) | (((rbx&255) & (0xe4))&255); rdx = (rdx&~255) | (((rdx&255) - (rbx&255))&255)
    rdx = (rdx&~255) | (((rdx&255) + (0x72))&255); rdx = (rdx&~255) | (((rdx&255) ^ (0x72))&255); rbx = (rdx&255) & M32
    rdx = (rbx&M32) & M32; rdx = ((rdx&M32) & (0x7b)) & M32; rdx = ((rdx&M32) + (rdx&M32)) & M32
    rdx = (-(rdx&M32)) & M32; rdx = ((rdx&M32) + (rbx&M32)) & M32; rdx = ((rdx&M32) + (0x1c5f1d7b)) & M32
    rsi = ((rsi&M32) ^ (0x34da9aaf)) & M32; rdx = ((rdx&M32) ^ (0x1c5f1d7b)) & M32; rdx = ((rdx&M32) | (rsi&M32)) & M32
    rsi = ((rdx + rdx)) & M32; rsi = ((rsi&M32) & (0x28593a1c)) & M32; rsi = (-(rsi&M32)) & M32
    rdx = ((rdx&M32) + (rsi&M32)) & M32; rdx = ((rdx&M32) + (0x142c9d0e)) & M32; rdi = ((rdi&M32) ^ (0x32d)) & M32
    rax = ((rax&M32) ^ (0x3669aeb3)) & M32; rax = ((rax&M32) & (rdi&M32)) & M32; rsi = ((rax + rax)) & M32
    rsi = ((rsi&M32) & (0x50032f94)) & M32; rsi = (-(rsi&M32)) & M32; rax = ((rax&M32) + (rsi&M32)) & M32
    rax = ((rax&M32) + (0x280197ca)) & M32; rdx = ((rdx&M32) ^ (0x142c9d0e)) & M32; rax = ((rax&M32) ^ (0x280197ca)) & M32
    rax = ((rax&M32) | (rdx&M32)) & M32; rdx = ((rax + rax)) & M32; rdx = ((rdx&M32) & (0x26)) & M32
    rax = ((rax&M32) - (rdx&M32)) & M32; rax = (rax&~255) | (((rax&255) + (0x93))&255); rdx = (rax&M32) & M32
    rdx = (rdx&~255) | (((rdx&255) ^ (0x3))&255); rdx = (rdx&~255) | (((rdx&255) + (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255)
    rax = (rax&~255) | (((rax&255) & (0xde))&255); rax = (rax&~255) | (((rax&255) ^ (0xf9))&255); rdx = (rdx&~255) | (((rdx&255) + (rax&255))&255)
    rax = (rdx&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x27))&255); m[(r15)] = (rcx&255)&255
    rax = (m[0x10b]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x390))]) & M32
    rcx = (m[(rbp + r12 + (-0x390))]) & M32; rsi = ((rax&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rax = ((rcx&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) | (rsi&255))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x90))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rdx = (m[0x5a3]) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x48))&255)
    rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x48))&255)
    rcx = (rcx&~255) | (((rcx&255) & (rdx&255))&255); rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x2))&255)
    rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x1))&255); rax = (rax&~255) | (((rax&255) & (rsi&255))&255)
    rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x64))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x32))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x1))&255); rax = (rax&~255) | (((rax&255) ^ (0x32))&255)
    rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x79))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xf2))&255); rdx = (m[0xed]) & M32
    rdi = ((rdx&M32) * (0xffffffa7)) & M32; rdi = (rdi&~255) | (((rdi&255) + (rcx&255))&255); rdi = (rdi&~255) | (((rdi&255) + (rax&255))&255)
    rax = ((rdi + rdi)) & M32; rax = (rax&~255) | (((rax&255) + (0x2))&255); rax = (rax&~255) | (((rax&255) & (0xe))&255)
    rdi = (rdi&~255) | (((rdi&255) - (rax&255))&255); rax = (m[0xef]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rcx = (u8(0x710)) & M64; rdx = (rdx&~255) | ((m[(rcx)])&255); rdx = (rdx&~255) | (((rdx&255) - (m[(rbp + rax + (-0x390))]))&255)
    rdi = (rdi&~255) | (((rdi&255) + (0xa0))&255); rdx = (rdx&~255) | (((rdx&255) + (0x62))&255); m[(rcx)] = (rdx&255)&255
    r13 = ((r13&M32) ^ (u4(0x7a0))) & M32; r13 = (r13&~255) | (((r13&255) & (0x91))&255); r13 = (r13&~255) | (((r13&255) ^ (0x10))&255)
    rax = ((r13 + r13)) & M32; rax = (rax&~255) | (((rax&255) & (0x20))&255); r13 = (r13&~255) | (((r13&255) - (rax&255))&255)
    r13 = (r13&~255) | (((r13&255) + (0x12))&255); rax = (r13&M32) & M32; rax = (rax&~255) | (((rax&255) & (0xf1))&255)
    r13 = (r13&~255) | (((r13&255) + (r13&255))&255); r13 = (r13&~255) | (((r13&255) & (0xe0))&255); rax = (rax&~255) | (((rax&255) - (r13&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x76))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) | (0x46))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0xe8))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x40))&255)
    rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = ((u4(0x138)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (rax&255))&255)
    rax = (rcx&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xad))&255); m[0x138] = (rcx&255)&255
    rax = (rdi&M32) & M32; rax = (rax&~255) | (((rax&255) & (0x3f))&255); rax = (rax&~255) | (((rax&255) ^ (0x1e))&255)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x7a))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x7d))&255); rax = (rax&~255) | (((rax&255) ^ (0x34))&255); rcx = ((rax + rax)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x3c))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x1e))&255)
    rax = (rax&255) & M32; rax = ((rax) ^ (0x4e)) & M64; rcx = (m[(rbp + rax + (-0x390))]) & M32
    rdx = (m[0x575]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x12))&255)
    rcx = ((rcx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) ^ (rdx&255))&255)
    rcx = (rcx&255) & M32; rdx = ((rcx + (rcx*2))) & M32; rdx = ((rdx&M32) << ((0x3) & 0x3f)) & M32
    rdx = ((rdx&M32) - (rcx&M32)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x62))&255); m[0x575] = (rdx&255)&255
    rdx = (u8(0x1d0)) & M64; r11 = (0x940) & M64; rbx = (m[(rax + r11)]) & M32
    rcx = (rcx&~255) | ((0x2)&255); rcx = (rcx&~255) | (((rcx&255) - (rbx&255))&255); rcx = (rcx&~255) | (((rcx&255) & (0x7))&255)
    rsi = (rsi&~255) | ((0x67)&255); rsi = (rsi&~255) | (((rsi&255) << ((rcx&255) & 0x3f))&255); rdx = (u4((rdx))) & M32
    rax = (rax&~255) | ((0x67)&255); rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xea))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x75))&255); rcx = ((rbx&M32) * (0x59)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x6))&255); rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rax = (rax&~255) | (((rax&255) >> ((rcx&255) & 0x3f))&255)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x8))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x4))&255); rax = (rax&~255) | (((rax&255) ^ (rsi&255))&255); rax = (rax&~255) | (((rax&255) ^ (0x71))&255)
    rcx = ((rdx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) & (rax&255))&255)
    rax = ((rcx + rcx)) & M32; rax = (rax&~255) | (((rax&255) & (0x84))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255)
    rax = ((rdx&M32) * (0x59)) & M32; rdx = ((rdx&M32) * (0xffffffb2)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0xda))&255)
    rdx = (rdx&~255) | (((rdx&255) & (0xb0))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255); rbx = (m[0x595]) & M32
    rsi = ((rbx&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rdx = ((u4(0xb8)) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rdx = (rdx&~255) | (((rdx&255) & (rsi&255))&255); rsi = ((rdx + rdx)) & M32
    rsi = (rsi&~255) | (((rsi&255) & (0x18))&255); rdx = (rdx&~255) | (((rdx&255) - (rsi&255))&255); rsi = ((rbx&M32) * (0x59)) & M32
    rbx = ((rbx&M32) * (0xffffffb2)) & M32; rbx = (rbx&~255) | (((rbx&255) + (0x1a))&255); rbx = (rbx&~255) | (((rbx&255) & (0x2c))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rbx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x3))&255); rbx = (m[0x59f]) & M32
    rbx = ((rbx&M32) * (0xffffffa7)) & M32; rbx = (rbx&~255) | (((rbx&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x16))&255)
    rsi = (rsi&~255) | (((rsi&255) & (rbx&255))&255); rbx = ((rsi + rsi)) & M32; rbx = (rbx&~255) | (((rbx&255) & (0x52))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rbx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x42))&255); rax = (rax&~255) | (((rax&255) + (0x45))&255)
    rdx = (rdx&~255) | (((rdx&255) + (0xc))&255); rsi = (rsi&~255) | (((rsi&255) + (0x29))&255); rdx = (rdx&~255) | (((rdx&255) ^ (0xc))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0x29))&255); rsi = (rsi&~255) | (((rsi&255) | (rdx&255))&255); rdx = ((rsi + rsi)) & M32
    rdx = (rdx&~255) | (((rdx&255) & (0x84))&255); rsi = (rsi&~255) | (((rsi&255) - (rdx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x42))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0x42))&255); rax = (rax&~255) | (((rax&255) ^ (0x58))&255); rax = (rax&~255) | (((rax&255) & (rsi&255))&255)
    rdx = ((rax + rax)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x8a))&255); rax = (rax&~255) | (((rax&255) - (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x45))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x42))&255); rax = (rax&~255) | (((rax&255) ^ (0x45))&255)
    rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x44))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rcx = (u8(0x608)) & M64; rdx = ((u4((rcx))) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x22))&255); rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rdx = (rdx&~255) | (((rdx&255) ^ (rax&255))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0x22))&255); rax = (rdx&255) & M32; rdx = ((rax + (rax*2))) & M32
    rdx = ((rdx&M32) << ((0x3) & 0x3f)) & M32; rdx = ((rdx&M32) - (rax&M32)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x62))&255)
    m[(rcx)] = (rdx&255)&255; rax = (rax&~255) | ((m[0x87b])&255); rax = (rax&~255) | (((rax&255) + (0x29))&255)
    rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x3f))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255)
    rax = (rax&~255) | (((rax&255) & (0x68))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x34))&255)
    rdx = (rcx&255) & M32; rdx = ((rdx) ^ (0x34)) & M64; rax = (rax&~255) | ((m[0x573])&255)
    rax = (rax&~255) | (((rax&255) - (m[(rbp + rdx + (-0x350))]))&255); rax = (rax&~255) | (((rax&255) + (0x62))&255); m[0x573] = (rax&255)&255
    rax = (m[0x142]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (rax&~255) | ((m[(rax + r11)])&255)
    m[0x11d] = (rax&255)&255; rax = (m[0x14b]) & M32; rcx = ((u4(0x118)) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32; rcx = ((rcx&M32) & (0x3f)) & M32
    rcx = (m[(rcx + r11)]) & M32; rsi = ((rcx&M32) * (0x45)) & M32; rcx = ((rcx&M32) * (0xffffff8a)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0xc))&255); rcx = (rcx&~255) | (((rcx&255) & (0xe))&255); rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (0x9d))&255); rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&~255) | (((rax&255) ^ (rsi&255))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x7))&255)
    rbx = (rcx&M32) & M32; rbx = (rbx&~255) | (((rbx&255) & (0x7c))&255); rax = (rax&~255) | (((rax&255) & (0x40))&255)
    rax = (rax&~255) | (((rax&255) ^ (rbx&255))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rcx = (rcx&~255) | (((rcx&255) - (rax&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x3c))&255); rax = (u8(0x790)) & M64; rsi = (m[(rax)]) & M32
    rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) ^ (rcx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0x3c))&255); rcx = (rsi&255) & M32; rsi = ((rcx + (rcx*2))) & M32
    rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rcx&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x62))&255)
    m[(rax)] = (rsi&255)&255; rsi = (rsi&~255) | ((m[0x87c])&255); rax = (rsi&M32) & M32
    rsi = (rsi&~255) | (((rsi&255) | (0x5))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x12))&255); rcx = ((rsi + rsi)) & M32
    rcx = (rcx&~255) | (((rcx&255) & (0x34))&255); rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255); rcx = (m[0x5a3]) & M32
    rax = (rax&~255) | ((~(rax&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x16))&255); rcx = ((rcx&M32) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x1e))&255); rsi = (rsi&~255) | (((rsi&255) & (rcx&255))&255)
    rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | ((~(rcx&255))&255); rcx = (rcx&~255) | (((rcx&255) + (rsi&255))&255)
    rax = (rax&~255) | (((rax&255) & (0x5))&255); rsi = ((rax + rax)) & M32; rsi = (rsi&~255) | (((rsi&255) & (0x2))&255)
    rax = (rax&~255) | (((rax&255) - (rsi&255))&255); rax = (rax&~255) | (((rax&255) + (0x51))&255); rax = (rax&~255) | (((rax&255) ^ (0x11))&255)
    rsi = ((rax + rax)) & M32; rsi = (rsi&~255) | (((rsi&255) & (0x36))&255); rax = (rax&~255) | (((rax&255) - (rsi&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x1b))&255); rcx = (rcx&~255) | (((rcx&255) & (0x15))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x14))&255)
    rsi = ((rcx + rcx)) & M32; rcx = (rcx&~255) | (((rcx&255) - (rsi&255))&255); rcx = (rcx&~255) | (((rcx&255) + (0x35))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x5a))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x34))&255); rcx = (rcx&~255) | (((rcx&255) | (rax&255))&255)
    rax = (rcx&M32) & M32; rax = (rax&~255) | (((rax&255) ^ (0x7e))&255); rcx = (rcx&~255) | (((rcx&255) + (rcx&255))&255)
    rsi = ((u4(0x8c)) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xfc))&255); rsi = (rsi&~255) | (((rsi&255) + (rax&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (rcx&255))&255); rax = (rsi&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xae))&255)
    m[0x8c] = (rcx&255)&255; rax = (m[0x115]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rax = (m[(rax + r11)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rcx = (rax&M32) & M32; rcx = ((rcx&M32) & (0x41)) & M32
    rcx = ((rcx&M32) + (rcx&M32)) & M32; rcx = (-(rcx&M32)) & M32; rax = ((rax&M32) + (rcx&M32)) & M32
    rax = ((rax&M32) + (0xd9ea041)) & M32; rax = ((rax&M32) ^ (0xd9ea041)) & M32; rbx = (u8(0x890)) & M64
    rcx = ((rbx + (0x5))) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rsi = (rax&M32) & M32
    rsi = ((rsi&M32) << ((rcx&255) & 0x3f)) & M32; rcx = (rcx&~255) | ((0x3)&255); rcx = (rcx&~255) | (((rcx&255) - (rbx&255))&255)
    rbx = ((rsi + rsi)) & M32; rbx = ((rbx&M32) & (0x6)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x7))&255)
    rax = ((rax&M32) >> ((rcx&255) & 0x3f)) & M32; rbx = (-(rbx&M32)) & M32; rcx = ((rsi + rbx)) & M32
    rcx = ((rcx&M32) + (0x23)) & M32; rsi = ((rax + rax)) & M32; rsi = ((rsi&M32) & (0x22)) & M32
    rsi = (-(rsi&M32)) & M32; rax = ((rax&M32) + (rsi&M32)) & M32; rax = ((rax&M32) + (0x31)) & M32
    rax = ((rax&M32) ^ (rcx&M32)) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = ((rax) ^ (0x12)) & M64
    rax = (rax&~255) | ((m[(rax + r11)])&255); m[0x80a] = (rax&255)&255; rax = (u4(0xe4)) & M32
    rcx = ((rax&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) & (0x8b))&255)
    rax = ((rax&M32) * (0xffffffb2)) & M32; rax = (rax&~255) | (((rax&255) + (0x1a))&255); rax = (rax&~255) | (((rax&255) | (0xed))&255)
    rax = (rax&~255) | (((rax&255) + (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x2a))&255); rax = (rax&~255) | (((rax&255) | (0x4))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x29))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x56))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x2b))&255); rax = (rax&~255) | (((rax&255) ^ (0x2b))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) * (0xab)) & M32; rax = ((rax&M32) >> ((0x9) & 0x3f)) & M32
    rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0xfa))&255); m[0x809] = (rcx&255)&255
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xa))&255); rcx = ((u4(0xe8)) * (0xffffffa7)) & M32
    m[0x808] = (rax&255)&255; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rax = (rcx&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + r11)]) & M32; rcx = ((u4(0x78)) * (0xffffffa7)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32; rcx = ((rcx&M32) & (0x3f)) & M32
    rcx = (m[(rbp + rcx + (-0x350))]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rcx = ((rcx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) | (rax&255))&255)
    rax = (rcx&M32) & M32; rax = (rax&~255) | (((rax&255) ^ (0x85))&255); rcx = (rcx&~255) | (((rcx&255) + (rcx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0xa))&255); rcx = (rcx&~255) | (((rcx&255) + (rax&255))&255); m[0x87a] = (rcx&255)&255
    rcx = (m[0x8b]) & M32; r15 = (u8(0x7e0)) & M64; rax = (m[(rbp + r15 + (-0x350))]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) * (0xab)) & M32; rax = ((rax&M32) >> ((0x9) & 0x3f)) & M32; rsi = ((rax + rax)) & M32
    rsi = (rsi&~255) | (((rsi&255) & (0x4c))&255); rax = (rax&~255) | (((rax&255) - (rsi&255))&255); rax = (rax&~255) | (((rax&255) + (0x26))&255)
    rsi = ((rcx&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rax = (rax&~255) | (((rax&255) ^ (0x26))&255)
    rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) | (rsi&255))&255); rbx = ((rcx + rcx)) & M32
    rbx = (rbx&~255) | (((rbx&255) & (0x8c))&255); rcx = (rcx&~255) | (((rcx&255) - (rbx&255))&255); rbx = (u8(0x700)) & M64
    rbx = (m[(rbx)]) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x46))&255); rbx = ((rbx&M32) * (0xffffffa7)) & M32
    rbx = (rbx&~255) | (((rbx&255) + (0x12))&255); rcx = (rcx&~255) | (((rcx&255) ^ (0x46))&255); rcx = (rcx&~255) | (((rcx&255) & (rbx&255))&255)
    rbx = ((rcx + rcx)) & M32; rbx = (rbx&~255) | (((rbx&255) & (0xba))&255); rcx = (rcx&~255) | (((rcx&255) - (rbx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) + (0x5d))&255); rax = (rax&~255) | (((rax&255) & (rsi&255))&255); rsi = ((rax + rax)) & M32
    rsi = (rsi&~255) | (((rsi&255) & (0xde))&255); rax = (rax&~255) | (((rax&255) - (rsi&255))&255); rax = (rax&~255) | (((rax&255) + (0x6f))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0x5d))&255); rax = (rax&~255) | (((rax&255) ^ (0x6f))&255); rax = (rax&~255) | (((rax&255) | (rcx&255))&255)
    rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x18))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0xc))&255); rcx = (u8(0x2f8)) & M64; rsi = (m[(rcx)]) & M32
    rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) ^ (rax&255))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0xc))&255); rax = (rsi&255) & M32; rsi = ((rax + (rax*2))) & M32
    rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x62))&255)
    m[(rcx)] = (rsi&255)&255; m[0x577] = (0x62)&255; rax = (m[0x718]) & M32
    rax = ((rax&M32) ^ (0xbd)) & M32; rcx = ((rax + rax)) & M32; rcx = ((rcx&M32) & (0x4e)) & M32
    rcx = (-(rcx&M32)) & M32; rax = ((rax&M32) + (rcx&M32)) & M32; rax = ((rax&M32) + (0x33dc927)) & M32
    rax = ((rax&M32) ^ (0x13e49a2)) & M32; rcx = ((rax + rax)) & M32; rcx = ((rcx&M32) & (0x40616d8)) & M32
    rcx = (-(rcx&M32)) & M32; rax = ((rax&M32) + (rcx&M32)) & M32; rax = ((rax&M32) + (0x2b530b6c)) & M32
    w4(0x8c8, (rax&M32) & M32); rax = ((rax&M32) & (0x3f)) & M32; rax = ((rax) ^ (0x3b)) & M64
    rax = (m[(rbp + rax + (-0x350))]) & M32; rcx = ((rax&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&M32) & M32; rax = (rax&~255) | (((rax&255) & (0xeb))&255); rcx = (rcx&~255) | (((rcx&255) + (rcx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0xc2))&255); rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0x75))&255)
    rcx = (u8(0x608)) & M64; rsi = (m[(rcx)]) & M32; rcx = (rdi&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0x7))&255); rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rsi = (rsi&~255) | (((rsi&255) & (rcx&255))&255); rbx = ((rsi + rsi)) & M32; rbx = (rbx&~255) | (((rbx&255) & (0x5e))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rbx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x2f))&255); rbx = (m[0x16d]) & M32
    rbx = ((rbx&M32) * (0xffffffa7)) & M32; rbx = (rbx&~255) | (((rbx&255) + (0x12))&255); rdi = (rdi&~255) | (((rdi&255) ^ (0xf8))&255)
    rdi = (rdi&~255) | (((rdi&255) & (rbx&255))&255); rbx = ((rdi + rdi)) & M32; rbx = (rbx&~255) | (((rbx&255) & (0xf4))&255)
    rdi = (rdi&~255) | (((rdi&255) - (rbx&255))&255); rdi = (rdi&~255) | (((rdi&255) + (0x7a))&255); rdi = (rdi&~255) | (((rdi&255) ^ (0x7a))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0x2f))&255); rsi = (rsi&~255) | (((rsi&255) | (rdi&255))&255); rdi = ((rsi + rsi)) & M32
    rdi = (rdi&~255) | (((rdi&255) & (0x18))&255); rsi = (rsi&~255) | (((rsi&255) - (rdi&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0xc))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (0xc))&255); rax = (rax&~255) | (((rax&255) ^ (0x75))&255); rax = (rax & ~0xffff) | (((rax&255) * (rsi&255)) & 0xffff)
    rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32
    rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x62))&255); m[0x14d] = (rsi&255)&255
    rax = (m[0xb6]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rbp + rax + (-0x350))]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) + (0x250ed580)) & M32; rsi = (m[0xfb]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&255) & M32; rdi = (rsi&M32) & M32
    rdi = ((rdi&M32) ^ (0x75baaffb)) & M32; rsi = ((rsi&M32) & (0xfffffffb)) & M32; rsi = ((rdi + (rsi*2))) & M32
    rsi = ((rsi&M32) + (0x8a455005)) & M32; rdi = (rsi&M32) & M32; rdi = ((rdi&M32) * (rdi&M32)) & M32
    rdi = ((rdi&M32) * (rsi&M32)) & M32; rsi = ((rdi + rdi)) & M32; rsi = ((rsi&M32) & (0x7b4f51ec)) & M32
    rsi = (-(rsi&M32)) & M32; rsi = ((rsi&M32) + (rdi&M32)) & M32; rsi = ((rsi&M32) + (0x3da7a8f6)) & M32
    rdi = (rsi&M32) & M32; rdi = ((rdi&M32) ^ (0x3da7a8f6)) & M32; rax = ((rax&M32) ^ (0x250ed580)) & M32
    rdi = ((rdi&M32) | (rax&M32)) & M32; rbx = ((rdi + rdi)) & M32; rbx = ((rbx&M32) & (0x1a)) & M32
    rbx = (-(rbx&M32)) & M32; rdi = ((rdi&M32) + (rbx&M32)) & M32; rdi = ((rdi&M32) + (0x4d)) & M32
    rdi = ((rdi&M32) & (0x54)) & M32; rdi = ((rdi&M32) ^ (0x50)) & M32; rbx = ((rdi + rdi)) & M32
    rbx = ((rbx&M32) & (0xffffffa0)) & M32; rbx = (-(rbx&M32)) & M32; rdi = ((rdi&M32) + (rbx&M32)) & M32
    rdi = ((rdi&M32) + (0xb107d6d9)) & M32; rdi = ((rdi&M32) ^ (0x14cfb4cd)) & M32; rdi = ((rdi&M32) + (0x90436b89)) & M32
    rsi = ((rsi&M32) ^ (0xf6)) & M32; rsi = ((rsi&M32) & (rax&M32)) & M32; rax = ((rsi + rsi)) & M32
    rax = ((rax&M32) & (0x480)) & M32; rax = (-(rax&M32)) & M32; rax = ((rax&M32) + (rsi&M32)) & M32
    rax = ((rax&M32) + (0x67bffe40)) & M32; rdi = ((rdi&M32) ^ (0x358b0989)) & M32; rax = ((rax&M32) ^ (0x67bffe40)) & M32
    rax = ((rax&M32) | (rdi&M32)) & M32; rsi = ((rax + rax)) & M32; rsi = ((rsi&M32) & (0x6e)) & M32
    rax = ((rax&M32) - (rsi&M32)) & M32; rax = (rax&~255) | (((rax&255) + (0x37))&255); rbx = (rax&M32) & M32
    rbx = (rbx&~255) | (((rbx&255) ^ (0x32))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xf4))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x9b))&255); rbx = (rbx&~255) | (((rbx&255) + (rcx&255))&255); rbx = (rbx&~255) | (((rbx&255) + (rax&255))&255)
    rbx = (rbx&~255) | (((rbx&255) + (0xfc))&255); rax = (rbx&M32) & M32; rax = (rax&~255) | (((rax&255) ^ (0x7e))&255)
    rbx = (rbx&~255) | (((rbx&255) + (rbx&255))&255); rbx = (rbx&~255) | (((rbx&255) & (0xfc))&255); rbx = (rbx&~255) | (((rbx&255) + (rax&255))&255)
    rcx = ((u4(0x584)) * (0xffffffa7)) & M32; m[0x807] = (rbx&255)&255; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&M32) & M32; rax = (rax & ~0xffff) | (((rax&255) * (rcx&255)) & 0xffff); rcx = (rax&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0x65))&255); rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xca))&255)
    rsi = ((u4(0x57c)) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (rcx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (rax&255))&255)
    rax = (rsi&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xed))&255); m[0x57c] = (rcx&255)&255
    rax = (rax&~255) | ((m[0x84])&255); m[0x595] = (rax&255)&255; rax = (m[0x127]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rcx = (rax&M32) & M32
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x48))&255); rsi = (u8(0x1b8)) & M64
    rdi = (m[(rsi)]) & M32; rdi = ((rdi&M32) * (0xffffffa7)) & M32; rdi = (rdi&~255) | (((rdi&255) ^ (0x80))&255)
    rdi = (rdi&~255) | (((rdi&255) + (rax&255))&255); r8 = (r8&~255) | (((r8&255) + (0x40))&255); rcx = (rcx&~255) | (((rcx&255) & (0x25))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0xbe))&255); rdi = (rdi&~255) | (((rdi&255) + (rcx&255))&255); rax = (rdi&255) & M32
    rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32
    rcx = (rcx&~255) | (((rcx&255) + (0x9e))&255); m[(rsi)] = (rcx&255)&255; rax = ((u4(0xf0)) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rax = (m[(rax + r11)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rax = (rax&~255) | (((rax&255) ^ (0xef))&255); rcx = ((rax + rax)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x1c))&255)
    rax = (rax&~255) | (((rax&255) - (rcx&255))&255); rax = (rax&~255) | (((rax&255) + (0xe))&255); rcx = (m[0xe7]) & M32
    rcx = ((rcx&M32) * (0xffffffa7)) & M32; r8 = (r8&~255) | (((r8&255) ^ (0x40))&255); r8 = (r8&~255) | (((r8&255) + (0x12))&255)
    m[0x806] = (r8&255)&255; r8 = (r8&~255) | (((r8&255) + (rcx&255))&255); rcx = (r8&M32) & M32
    rcx = (rcx&~255) | (((rcx&255) ^ (0x61))&255); r8 = (r8&~255) | (((r8&255) + (r8&255))&255); r8 = (r8&~255) | (((r8&255) & (0xc2))&255)
    r8 = (r8&~255) | (((r8&255) + (rcx&255))&255); r8 = (r8&~255) | (((r8&255) + (0x9f))&255); rax = (rax&~255) | (((rax&255) ^ (0xe))&255)
    rax = (rax&~255) | (((rax&255) & (r8&255))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0xdf))&255)
    m[0x805] = (rcx&255)&255; rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xbe))&255)
    m[0x804] = (rax&255)&255; rax = (m[(rdx + r11)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rcx = (rax&M32) & M32
    rcx = ((rcx&M32) ^ (0x7dbcd9ed)) & M32; rax = ((rax&M32) & (0xffffffed)) & M32; rax = ((rcx + (rax*2))) & M32
    rax = ((rax&M32) + (0x82432613)) & M32; rax = ((rax&M32) * (rax&M32)) & M32; rcx = (rax&M32) & M32
    rcx = ((rcx&M32) ^ (0x6fe7f3f7)) & M32; rax = ((rax&M32) & (0xefe7f3f7)) & M32; rax = ((rcx + (rax*2))) & M32
    rax = ((rax&M32) + (0x90180c09)) & M32; rcx = (0xaaaaaaab) & M32; rcx = ((rcx) * (rax)) & M64
    rcx = ((rcx) >> ((0x21) & 0x3f)) & M64; rax = (rcx&M32) & M32; rax = ((rax&M32) & (0x5a)) & M32
    rax = ((rax&M32) + (rax&M32)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0xda))&255)
    rcx = (rcx&~255) | (((rcx&255) ^ (0xda))&255); rax = (rcx&255) & M32; rcx = ((rax + (rax*2))) & M32
    rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32; rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255)
    m[0x164] = (rcx&255)&255; rax = (u8(0x300)) & M64; rax = (m[(rax)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rdx = (rax&255) & M32
    rax = ((rdx + rdx)) & M32; rax = ((rax&M32) & (0x22)) & M32; rax = (-(rax&M32)) & M32
    rcx = ((rdx + rax)) & M32; rcx = ((rcx&M32) + (0x3564711)) & M32; rax = (rax&~255) | ((m[0x87a])&255)
    rax = (rax&~255) | (((rax&255) + (0x3b))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rax = (m[(rax + r11)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255)
    rsi = (rax&255) & M32; rax = ((rsi + rsi)) & M32; rax = ((rax&M32) & (0xffffffb2)) & M32
    rax = (-(rax&M32)) & M32; rax = ((rax&M32) + (rsi&M32)) & M32; rax = ((rax&M32) + (0x283c67d9)) & M32
    rsi = (rsi&~255) | (((rsi&255) & (rdx&255))&255); rdx = ((rsi + rsi)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x6c))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rdx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x36))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x36))&255)
    rdx = (rsi&255) & M32; rsi = ((rdx + rdx)) & M32; rsi = ((rsi&M32) & (0x6)) & M32
    rsi = (-(rsi&M32)) & M32; rdx = ((rdx&M32) + (rsi&M32)) & M32; rdx = ((rdx&M32) + (0x3cc43003)) & M32
    rsi = (m[0x152]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rsi = (rsi&255) & M32; rsi = ((rsi&M32) & (0x3f)) & M32; rsi = (m[(rbp + rsi + (-0x350))]) & M32
    rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&255) & M32
    rdi = (rsi&M32) & M32; rdi = ((rdi&M32) ^ (0x553f96df)) & M32; rsi = ((rsi&M32) & (0xffffffdf)) & M32
    rsi = ((rdi + (rsi*2))) & M32; rsi = ((rsi&M32) + (0xaac06921)) & M32; rsi = ((rsi&M32) * (rsi&M32)) & M32
    rdi = ((rsi + rsi)) & M32; rdi = ((rdi&M32) & (0x52c008f6)) & M32; rdi = (-(rdi&M32)) & M32
    rsi = ((rsi&M32) + (rdi&M32)) & M32; rsi = ((rsi&M32) + (0x2960047b)) & M32; rsi = ((rsi&M32) ^ (0x47b)) & M32
    rcx = ((rcx&M32) ^ (0x3564711)) & M32; rcx = ((rcx&M32) & (rsi&M32)) & M32; rdi = ((rcx + rcx)) & M32
    rdi = ((rdi&M32) & (0xdbc14cf6)) & M32; rdi = (-(rdi&M32)) & M32; rdi = ((rdi&M32) + (rcx&M32)) & M32
    rdi = ((rdi&M32) + (0x6de0a67b)) & M32; rcx = (rcx&~255) | ((0x2)&255); rdi = ((rdi&M32) ^ (0x6de0a67b)) & M32
    rdx = ((rdx&M32) ^ (0x3cc43003)) & M32; rdx = ((rdx&M32) | (rdi&M32)) & M32; rdi = ((rdx + rdx)) & M32
    rdi = ((rdi&M32) & (0xbf4c2768)) & M32; rdi = (-(rdi&M32)) & M32; rdx = ((rdx&M32) + (rdi&M32)) & M32
    rdx = ((rdx&M32) + (0x5fa613b4)) & M32; rax = ((rax&M32) ^ (0x283c67d9)) & M32; rax = ((rax&M32) & (rsi&M32)) & M32
    rsi = ((rax + rax)) & M32; rsi = ((rsi&M32) & (0x3192ad18)) & M32; rsi = (-(rsi&M32)) & M32
    rax = ((rax&M32) + (rsi&M32)) & M32; rax = ((rax&M32) + (0x18c9568c)) & M32; rdx = ((rdx&M32) ^ (0x5fa613b4)) & M32
    rax = ((rax&M32) ^ (0x18c9568c)) & M32; rax = ((rax&M32) | (rdx&M32)) & M32; rdx = ((rax + rax)) & M32
    rdx = ((rdx&M32) & (0x44)) & M32; rax = ((rax&M32) - (rdx&M32)) & M32; rdx = (m[0x59d]) & M32
    rax = (rax&~255) | (((rax&255) + (0x22))&255); rbx = (rax&M32) & M32; rbx = (rbx&~255) | (((rbx&255) ^ (0xc1))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xc6))&255); rax = (rax&~255) | (((rax&255) ^ (0x44))&255)
    rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (rbx&255))&255); rdx = (rdx&~255) | (((rdx&255) + (rax&255))&255)
    rax = (rdx&255) & M32; rdx = ((rax + (rax*2))) & M32; rdx = ((rdx&M32) << ((0x3) & 0x3f)) & M32
    rdx = ((rdx&M32) - (rax&M32)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x9b))&255); m[0x59d] = (rdx&255)&255
    rax = ((u4(0xbc)) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32
    rax = ((rax&M32) & (0x3f)) & M32; rax = (m[(rax + r11)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) * (0xcd)) & M32
    rax = ((rax&M32) >> ((0xa) & 0x3f)) & M32; m[0x803] = (rax&255)&255; rax = (rax&~255) | (((rax&255) + (rax&255))&255)
    rax = (rax&~255) | ((-(rax&255))&255); m[0x802] = (rax&255)&255; rax = (u8(0x708)) & M64
    rdx = (m[(rax)]) & M32; rsi = ((rdx&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rax = (rsi&M32) & M32; rax = (rax&~255) | (((rax&255) & (0xf6))&255); rsi = (rsi&~255) | (((rsi&255) + (rsi&255))&255)
    rsi = (rsi&~255) | (((rsi&255) & (0x68))&255); rax = (rax&~255) | (((rax&255) - (rsi&255))&255); rax = (rax&~255) | (((rax&255) + (0x35))&255)
    rsi = ((rdx&M32) * (0x59)) & M32; rdx = ((rdx&M32) * (0xffffffb2)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0xda))&255)
    rdx = (rdx&~255) | (((rdx&255) & (0xb4))&255); rsi = (rsi&~255) | (((rsi&255) - (rdx&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x47))&255)
    rdx = (u8(0x608)) & M64; rdx = (m[(rdx)]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x5a))&255); rsi = (rsi&~255) | (((rsi&255) & (rdx&255))&255)
    rdx = ((rsi + rsi)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xa8))&255); rsi = (rsi&~255) | (((rsi&255) - (rdx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (0x54))&255); rax = (rax&~255) | (((rax&255) ^ (0x35))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x54))&255)
    rsi = (rsi&~255) | (((rsi&255) | (rax&255))&255); r8 = (rsi&M32) & M32; rsi = (rsi&~255) | (((rsi&255) + (rsi&255))&255)
    rsi = (rsi&~255) | (((rsi&255) & (0xee))&255); rax = ((u4(0x114)) * (0xffffffa7)) & M32; m[0x800] = (rsi&255)&255
    rax = (rax&~255) | (((rax&255) + (0x12))&255); rax = (rax&255) & M32; rax = ((rax&M32) & (0x3f)) & M32
    rax = (m[(rbp + rax + (-0x390))]) & M32; rdi = ((rax&M32) * (0xffffffa7)) & M32; rdi = (rdi&~255) | (((rdi&255) + (0x12))&255)
    rax = (rdi&M32) & M32; rax = (rax&~255) | (((rax&255) & (0x25))&255); rdi = (rdi&~255) | (((rdi&255) + (rdi&255))&255)
    rdi = (rdi&~255) | (((rdi&255) & (0xa))&255); rsi = (m[0x12a]) & M32; rsi = ((rsi&M32) * (0xffffffa7)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0x12))&255); rsi = (rsi&255) & M32; rsi = ((rsi&M32) & (0x3f)) & M32
    rsi = (m[(rbp + rsi + (-0x390))]) & M32; rdx = (m[(rbp + r15 + (-0x390))]) & M32; rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rsi = ((rsi&M32) * (0xffffffa7)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x12))&255)
    rbx = (rsi&M32) & M32; rbx = (rbx&~255) | (((rbx&255) >> ((rcx&255) & 0x3f))&255); rax = (rax&~255) | (((rax&255) - (rdi&255))&255)
    rdi = ((rbx + rbx)) & M32; rcx = ((rdx&M32) * (0x59)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x6))&255)
    rcx = (rcx&~255) | (((rcx&255) & (0x7))&255); rsi = (rsi&~255) | (((rsi&255) << ((rcx&255) & 0x3f))&255); rdi = (rdi&~255) | (((rdi&255) & (0xac))&255)
    rbx = (rbx&~255) | (((rbx&255) - (rdi&255))&255); rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0xf6))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255); r8 = (r8&~255) | (((r8&255) ^ (0xf7))&255); m[0x801] = (r8&255)&255
    rax = (rax&~255) | (((rax&255) + (0xf))&255); rbx = (rbx&~255) | (((rbx&255) + (0x56))&255); rsi = (rsi&~255) | (((rsi&255) + (0x7b))&255)
    rsi = (rsi&~255) | (((rsi&255) ^ (rbx&255))&255); rsi = (rsi&~255) | (((rsi&255) & (0xda))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0xb))&255)
    rcx = ((rsi + rsi)) & M32; rcx = (rcx&~255) | (((rcx&255) & (0x34))&255); rsi = (rsi&~255) | (((rsi&255) - (rcx&255))&255)
    rsi = (rsi&~255) | (((rsi&255) + (0x1a))&255); rax = (rax&~255) | (((rax&255) ^ (0xf))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x19))&255)
    rsi = (rsi&~255) | (((rsi&255) | (rax&255))&255); rax = ((rsi + rsi)) & M32; rax = (rax&~255) | (((rax&255) & (0x28))&255)
    rsi = (rsi&~255) | (((rsi&255) - (rax&255))&255); rsi = (rsi&~255) | (((rsi&255) + (0x14))&255); rsi = (rsi&~255) | (((rsi&255) ^ (0x11))&255)
    rax = (rsi&255) & M32; rcx = ((rax + (rax*2))) & M32; rcx = ((rcx&M32) << ((0x3) & 0x3f)) & M32
    rcx = ((rcx&M32) - (rax&M32)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x62))&255); rax = (u8(0x270)) & M64
    m[(rax)] = (rcx&255)&255; rax = (m[0x577]) & M32; rcx = (m[0xdf]) & M32
    rcx = ((rcx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255); rcx = (rcx&255) & M32
    rcx = ((rcx&M32) & (0x3f)) & M32; rcx = (m[(rcx + r11)]) & M32; rdx = ((rax&M32) * (0xffffffa7)) & M32
    rdx = (rdx&~255) | (((rdx&255) + (0x12))&255); rcx = ((rcx&M32) * (0xffffffa7)) & M32; rcx = (rcx&~255) | (((rcx&255) + (0x12))&255)
    rax = (rcx&M32) & M32; rax = (rax&~255) | (((rax&255) | (rdx&255))&255); rsi = ((rax + rax)) & M32
    rsi = (rsi&~255) | (((rsi&255) & (0xcc))&255); rax = (rax&~255) | (((rax&255) - (rsi&255))&255); rcx = (rcx&~255) | (((rcx&255) & (rdx&255))&255)
    rdx = ((rcx + rcx)) & M32; rdx = (rdx&~255) | (((rdx&255) & (0x62))&255); rcx = (rcx&~255) | (((rcx&255) - (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x66))&255); rdx = (rax&M32) & M32; rdx = (rdx&~255) | (((rdx&255) & (0xc0))&255)
    rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0x80))&255); rax = (rax&~255) | (((rax&255) + (rdx&255))&255)
    rax = (rax&~255) | (((rax&255) + (0x53))&255); rcx = (rcx&~255) | (((rcx&255) + (0x31))&255); rax = (rax&~255) | (((rax&255) & (0xc0))&255)
    rax = (rax&~255) | (((rax&255) | (rcx&255))&255); rcx = (rax&M32) & M32; rcx = (rcx&~255) | (((rcx&255) ^ (0x35))&255)
    m[0x7ff] = (rcx&255)&255; rax = (rax&~255) | (((rax&255) + (rax&255))&255); rax = (rax&~255) | (((rax&255) & (0xf6))&255)
    rax = (rax&~255) | (((rax&255) ^ (0x9d))&255); m[0x8a3] = (rax&255)&255; rax = ((rax&M32) ^ (rax&M32)) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; r15 = (u8(0x2e8)) & M64; m[0x900:0x910] = bytes([0xad]*16)
    r11 = 0x900; r15 = 0x980; rax = (m[(r11)]) & M32; rdx = (rdx&~255) | ((m[0x8c8])&255)
    rbx = (rdx&M32) & M32; rbx = (rbx&~255) | (((rbx&255) ^ (0x84))&255); rdx = (rdx&~255) | (((rdx&255) + (rdx&255))&255)
    rdx = (rdx&~255) | (((rdx&255) ^ (0xf6))&255); rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (rbx&255))&255)
    rax = (rax&~255) | (((rax&255) + (rdx&255))&255); rax = (rax&255) & M32; rdx = ((rax + (rax*2))) & M32
    rdx = ((rdx&M32) << ((0x3) & 0x3f)) & M32; rdx = ((rdx&M32) - (rax&M32)) & M32; rdx = (rdx&~255) | (((rdx&255) + (0x97))&255)
    m[(r11)] = (rdx&255)&255; rax = ((rax&M32) ^ (rax&M32)) & M32; rax = (rax&~255) | ((1)&255)
    rdx = (m[(r11 + rax)]) & M32; rdx = ((rdx&M32) * (0xffffffa7)) & M32; rdx = (rdx&~255) | (((rdx&255) + (m[0x87a]))&255)
    rdx = (rdx&255) & M32; rsi = ((rdx + (rdx*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32
    rsi = ((rsi&M32) - (rdx&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0xd))&255); m[(r11 + rax)] = (rsi&255)&255
    r8 = (0x1248c1aa) & M32; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x2) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x806]))&255)
    rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32
    rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x62))&255); m[(r11 + rdx)] = (rsi&255)&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x3) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x79))&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x4) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; rax = (rax&~255) | ((m[(r11 + rdx)])&255)
    rax = (rax&~255) | (((rax&255) + (m[0x80a]))&255); rax = (rax&~255) | (((rax&255) + (0x9e))&255); m[(r11 + rdx)] = (rax&255)&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x5) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; rax = (m[(r11 + rdx)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x87e]))&255); rax = (rax&255) & M32
    rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0x3d))&255); m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32
    rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x6) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x79))&255; rsi = (u4((r15))) & M32
    rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x7) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (m[0x807]))&255); rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32
    rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0xae))&255)
    m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x8) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x9) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x809]))&255)
    rax = (rax&~255) | (((rax&255) - (m[0x808]))&255); rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32
    rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x16))&255)
    m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0xa) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0xb) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0xc) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0xd) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0xe) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0xf) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x8c))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x10) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x14))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x11) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rbx = (rbx&~255) | ((m[0x87c])&255)
    rbx = (rbx&~255) | (((rbx&255) ^ (0x16))&255); rbx = (rbx&~255) | (((rbx&255) + (rax&255))&255); rax = (rbx&255) & M32
    rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32
    m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x12) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x87d]))&255)
    rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32
    rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0x7d))&255); m[(r11 + rdx)] = (rsi&255)&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x13) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x14))&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x14) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; rax = (m[(r11 + rdx)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x87f]))&255); rax = (rax&255) & M32
    rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0xab))&255); m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32
    rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x15) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32
    rax = (rax&~255) | (((rax&255) + (m[0x803]))&255); rax = (rax&~255) | (((rax&255) + (m[0x802]))&255); rax = (rax&~255) | (((rax&255) + (m[0x801]))&255)
    rax = (rax&~255) | (((rax&255) + (m[0x800]))&255); rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32
    rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0xe3))&255)
    m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x16) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x14))&255; rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32
    rax = (0x17) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32
    rax = (m[(r11 + rdx)]) & M32; rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x87b]))&255)
    rax = (rax&255) & M32; rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32
    rsi = ((rsi&M32) - (rax&M32)) & M32; rsi = (rsi&~255) | (((rsi&255) + (0xaf))&255); m[(r11 + rdx)] = (rsi&255)&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x18) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x19) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x1a) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x1b) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255
    rsi = (u4((r15))) & M32; rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x1c) & M32
    rdx = ((rdx&M32) ^ (rdx&M32)) & M32; _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; rax = (m[(r11 + rdx)]) & M32
    rax = ((rax&M32) * (0xffffffa7)) & M32; rax = (rax&~255) | (((rax&255) + (m[0x805]))&255); rax = (rax&~255) | (((rax&255) + (m[0x804]))&255)
    rax = (rax&~255) | (((rax&255) + (m[0x7ff]))&255); rax = (rax&~255) | (((rax&255) + (m[0x8a3]))&255); rax = (rax&255) & M32
    rsi = ((rax + (rax*2))) & M32; rsi = ((rsi&M32) << ((0x3) & 0x3f)) & M32; rsi = ((rsi&M32) - (rax&M32)) & M32
    rsi = (rsi&~255) | (((rsi&255) + (0xb2))&255); m[(r11 + rdx)] = (rsi&255)&255; rsi = (u4((r15))) & M32
    rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x1d) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255; rsi = (u4((r15))) & M32
    rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x1e) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255; rsi = (u4((r15))) & M32
    rsi = ((rsi&M32) ^ (r8&M32)) & M32; rax = (0x1f) & M32; rdx = ((rdx&M32) ^ (rdx&M32)) & M32
    _num = ((rdx & M32) << 32) | (rax & M32); _den = (rsi&M32); rax = (_num // _den) & M32; rdx = (_num % _den) & M32; m[(r11 + rdx)] = ((m[(r11 + rdx)]) + (0x21))&255
    _dec = _AFF_DEC
    return (bytes(_dec[x] for x in m[0x70:0x1af]), bytes(_dec[x] for x in m[0x570:0x5b0]), bytes(_dec[x] for x in m[0x5b0:0x5f0]), bytes(_dec[x] for x in m[0x900:0x910]))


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
