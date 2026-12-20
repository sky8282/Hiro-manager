#!/usr/bin/env python3
"""Authenticated wrapper container decoding in pure Python."""

import hashlib
import struct

from . import mutate_b, stages
from .v_semantic import v_from_aid

try:
    from Crypto.Cipher import AES as _PyCryptoAES
    def _aes128_ecb_encrypt(key: bytes, block: bytes) -> bytes:
        return _PyCryptoAES.new(key, _PyCryptoAES.MODE_ECB).encrypt(block)
except ImportError:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def _aes128_ecb_encrypt(key: bytes, block: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(block) + enc.finalize()

from .derive_pure import derive_ca60 as _derive_ca60
from .xform_pure import xform_ct as _xform_ct

# Stage (a) constants
T_PRE = bytes.fromhex(
    'f234bb156112aeade7c887e223869932f42da8142307ffebf498c3a12b948d32'
    'e43cfd513551edf3f18ad1f13b84db00f43dad443206fdeba59ac3a028948b3f'
    'e43ef9516556edfdf48a86a43b84db2af13cbb143a12affbe798d4e279d79939'
    'f02dad482304f8c1f79ad5f72a81892aa03cbb453012f4f9e79edbe27fd19968'
    'a02da9132302aceba593c3a67d94dc33e43caa513500edf3f48ad4a63b818100f'
    '43dad443204fdeba4c9c3f37f94dc6be46baf516001edf2a28a82f03bd1802af'
    '739bb106212fdafe7ccd4e229d79938a12daa482356acc1f79ad5f72a83892aa'
    '53cbb413112a9f2e7ccd1e27e85996ff12df8492303fdebf49bc3f52d94dc'
)
TABLES_INIT = bytes.fromhex(
    '0ad686be53733c3588291192af9ad8e7633e0edee1b80714d5f80d676c36f46b'
    'ad8c505b10de6f4ec20a2ddac6f2bb0c09fa6dc9257042c9dda15fc96f07bf1b'
    '3022743028733024293025253022213026283023203076233021283027273025'
    '203020723071291a202026247174203024203073243075713076753027223029'
)
MASK26 = bytes.fromhex('bfbfbfb7b7b7b7bfbfbfbff7f7f7f7fffffffff7f7f7f7ffffff')
A2 = bytes.fromhex('48bcfa29e1c5cd599a8ee714527e9d52')
B2 = bytes.fromhex('08f042e884970dc8460eddb7880a12837c')
C2 = bytes.fromhex('7ca22b2f316f2ee3db2099258fc5c99b')

# Stage (c) lookup tables
T1 = bytes.fromhex('3bc60a047b02c017077047e0c291e96f')
T2 = bytes.fromhex('44c90d732320c152b71e3ce9f17a6920')
T3 = bytes.fromhex('23bb655233c713a65f4f5b9ea6fc649b4c')

# Stage (d) periodic masks and MD5 padding
M_CA80 = bytes.fromhex('c40d9b710332cdcbc7aae3c21bb4b90a')
M_5FCF0 = bytes.fromhex('622033652038640a3030363463663020')
M_5FFD8 = bytes.fromhex('2063642033662062312035322031380a')
P1 = bytes.fromhex('662062652036380a3030363436663020')
P2 = bytes.fromhex('32662061382064312039362034612036')
M1_OUT = bytes.fromhex('b23b2c23f9306504e7ac16d0d1ccd9e0')


def _xcyc(data: bytes, mask: bytes) -> bytes:
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(data))


def _mix_stage_c(buf16: bytes) -> bytes:
    """Stage (c) 0x5f9e0..0x5fb2c: 256-step 16-byte nonlinear mix."""
    buf = bytearray(buf16)
    L = len(buf)
    for step in range(256):
        r8 = step % L
        i1 = ((step - 7) & 0xFFFFFFFF) % L
        a1 = i1 & 15
        cl = (T1[a1] ^ buf[i1] ^ T2[a1] ^ ((a1 * 0x67) & 0xFF) ^ T3[a1 + 1]) & 0xFF
        i2 = ((step - 37) & 0xFFFFFFFF) % L
        a2 = i2 & 15
        dil = (T1[a2] ^ buf[i2] ^ T2[a2] ^ ((a2 * 0x67) & 0xFF) ^ T3[a2 + 1]) & 0xFF
        sil = ((cl * 2) - ((cl * 4) & 0x90)) & 0xFF
        i3 = ((step - 177) & 0xFFFFFFFF) % L
        a3 = i3 & 15
        bl = (T1[a3] ^ buf[i3] ^ T2[a3] ^ ((a3 * 0x67) & 0xFF) ^ T3[a3 + 1]) & 0xFF
        cl = cl >> 7
        al = (cl * 2) & 0xFF
        cl = (cl - al) & 0xFF
        sil = (sil + 0x48) & 0xFF
        cl = ((cl + 0x65) & 0xFF) ^ 0x65
        cl = (cl | sil) & 0xFF
        al = cl ^ 0x48
        cl = (cl * 2) & 0x26
        al = (al - cl) & 0xFF
        cl = dil >> 2
        dl = (dil >> 1) & 0x48
        cl = (cl - dl + 0x24) & 0xFF
        dil = ((dil << 6) & 0xFF) | cl
        dil ^= 0x24
        cl = (dil * 2) & 0xFA
        dil = (dil - cl) & 0xFF
        cl = bl >> 3
        dl = (bl >> 2) & 0x3C
        cl = (cl - dl + 0x1E) & 0xFF
        bl = ((bl << 5) & 0xFF) | cl
        cl = bl ^ 0x1E
        dl = cl & 0x77
        bl = (bl & 0x20) ^ dl
        bl = (bl * 2) & 0xFF
        cl = (cl - bl) & 0xFF
        dil = (dil + 0x7D) & 0xFF
        cl = ((cl + 0x57) & 0xFF) ^ dil
        al = ((al + 0x13) & 0xFF) ^ buf[r8] ^ cl ^ 0x39
        buf[r8] = al
    return bytes(buf)


def _parse_records(plain: bytes) -> dict:
    """Parse 12B header + TLV records into f1..f5 dict."""
    if len(plain) < 12:
        raise ValueError('payload too short')
    ver, magic, area = struct.unpack('>III', plain[:12])
    if ver != 1 or magic != 0x30392033 or 12 + area > len(plain):
        raise ValueError(f'invalid payload header: ver={ver}, magic={hex(magic)}, area={area}')
    recs = {}
    off = 12
    end = 12 + area
    while off < end:
        if off + 8 > end:
            raise ValueError('truncated record header')
        tag, ln = struct.unpack('>II', plain[off : off + 8])
        off += 8
        if off + ln > end:
            raise ValueError(f'truncated record body for tag {hex(tag)}')
        recs[tag] = plain[off : off + ln]
        off += ln
    return {
        'f1': struct.unpack('>Q', recs[0x34203837])[0],
        'f2': recs[0x20356520],
        'f3': recs[0x63332035],
        'f4': recs[0x320A3030],
        'f5': recs[0x8F72B01C],
    }


def _run_flow_detail(sample_bytes: bytes, aid: str) -> dict:
    if len(sample_bytes) < 8 + 16 + 16 + 20:
        raise ValueError('sample packet too short')
    ver, plen = struct.unpack('>II', sample_bytes[:8])
    if ver != 1 or 8 + plen + 16 + 20 >= len(sample_bytes):
        raise ValueError(f'invalid packet header: ver={ver}, prefix_len={plen}')
    prefix = sample_bytes[8 : 8 + plen]
    iv = sample_bytes[8 + plen : 8 + plen + 16]
    ct = sample_bytes[8 + plen + 16 : -20]
    tail = sample_bytes[-20:]
    if (len(ct) % 16) != 0:
        raise ValueError(f'ciphertext length {len(ct)} is not a multiple of 16')

    # 1. Compute 20B V from aid
    V = v_from_aid(aid)

    # 2. Stage (a): prepare 255B work buffer + 319B state init + 1276-step diffusion
    buf = bytearray(T_PRE)
    for i in range(18):
        buf[i] ^= V[i]
    for i in range(plen):
        buf[18 + i] ^= prefix[i]
    for i in range(26):
        buf[i] ^= MASK26[i]
    state = stages.init_state(buf, 26 + plen, A2, B2, C2)
    state = stages.diffuse_state(state, 1276)
    tables = bytearray(TABLES_INIT)

    # 3. Stage (b): mutate state/tables + produce 16B before_ft + fold tables/state
    before_ft = mutate_b.mutate(state, tables)
    ft = stages.fold_tables(before_ft, tables)
    folded = stages.fold_state_plus83(ft, state)

    # 4. Stage (c): 256-step 16B mix
    mix16 = _mix_stage_c(folded)

    # 5. Stage (d) part 1: masked MD5 chain -> ca50 & 20B tail verification
    buf[:16] = mix16
    md5_1 = hashlib.md5(_xcyc(bytes(buf[:255]), M_CA80)).digest()
    cb80_2 = _xcyc(_xcyc(md5_1, M_CA80), M_5FCF0)
    cb80_3 = _xcyc(cb80_2, M_5FFD8)
    ca50 = hashlib.md5(P1 + _xcyc(cb80_3, M_CA80) + P2).digest()
    s1 = hashlib.sha1(sample_bytes[4:-20]).digest()
    expected_tail = _aes128_ecb_encrypt(ca50, s1[:16]) + s1[16:20]
    if expected_tail != tail:
        raise ValueError('tail verification failed')

    # 6. Stage (d) part 2: ca60 derivation + transform + m1 unmask + TLV parse
    ca60 = _derive_ca60(cb80_2)
    raw_buf = _xform_ct(ca60, iv, ct)
    plain = _xcyc(raw_buf, M1_OUT)
    fields = _parse_records(plain)
    return {
        'fields': fields,
        'V': V,
        'before_ft': before_ft,
        'mix16': mix16,
        'md5_1': md5_1,
        'cb80_2': cb80_2,
        'ca50': ca50,
        'ca60': ca60,
        'raw_buf': raw_buf,
        'plain': plain,
    }


def run_flow(sample_bytes: bytes, aid: str) -> dict:
    """Authenticate and decode a wrapper container into its five state fields."""
    return _run_flow_detail(sample_bytes, aid)['fields']


