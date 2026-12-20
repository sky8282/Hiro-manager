"""Pure-Python sbsync packet generation (708B) - ported from tmp/s5b_generate.py."""

import hashlib
import hmac
import os
import struct
import time
from typing import Optional

from .crypto import cbc_decrypt, cbc_encrypt, ecb_encrypt


# === 协议与算法固定常量（来自 S4/S5 实证） ===
HEADER_4B = bytes.fromhex('04020001')
MAC_KEY_MASK_20B = bytes.fromhex('298b81fbf2218cfdf4dafd4f09990ea5c67a26c1')
WB3_MASTER_KEY = bytes.fromhex('7a957c7bca06e4622d6ceaaac939c690')
INNER_IV_16B = bytes.fromhex('26ec5af12f71ab6ad2943eae684dd8c3')
TLV2_CONST42 = struct.pack('>I', 0x42)
TLV3_CONST0 = struct.pack('>I', 0x0)
TLV4_VERSION = bytes.fromhex('01490000')
TLV12_CONST16 = bytes.fromhex('00000001000000000000000000000000')
TLV13_CONST12 = bytes.fromhex('000000010000000005000002')
BOOTSTRAP_TLV10 = bytes.fromhex('000000000405060708090a0b0c0d0e0f10')
BOOTSTRAP_TLV13 = bytes(4)
FSI_EXPIRY_WINDOW_SECONDS = 30 * 86400
PROV_BLOB_DEFAULT_LEN = 103

# 14 条 16B 对齐 TLV 定义（总计 672B = 42 * 16B）
# 元组: (name, tag_8b, padded_len, default_val_len)
TLV_TAGS = [
    ('sync_type',     bytes.fromhex('0fce6514f2ff4860'), 16,   4),
    ('dsid',          bytes.fromhex('8e338ed8f25c1ca1'), 16,   8),
    ('const_42',      bytes.fromhex('5fcac2ce0b03ac4a'), 16,   4),
    ('const_0',       bytes.fromhex('31aec49c4e24b122'), 16,   4),
    ('version_0149',  bytes.fromhex('991cf04adddb793e'), 16,   4),
    ('unix_ts',       bytes.fromhex('191244a82046603d'), 16,   8),
    ('in_payload_60', bytes.fromhex('7cec558d741cf3f5'), 64,  60),
    ('nonce_4b',      bytes.fromhex('2c23cac3ac541d05'), 16,   4),
    ('token_48b',     bytes.fromhex('9c89d589224c9b38'), 64,  48),
    ('field_16b',     bytes.fromhex('5581caa1d0a845b3'), 32,  16),
    ('prov_blob_103', bytes.fromhex('8ae076c3bcdfd5d8'), 112, 103),
    ('fsi_expiry',    bytes.fromhex('38ed5984ca76529d'), 16,   8),
    ('const_16b',     bytes.fromhex('c48273000e5f4895'), 32,  16),
    ('const_12b',     bytes.fromhex('bdc367843cf56853'), 16,  12),
]


def machine_id18_from_guid(guid: str) -> bytes:
    """从设备 111 字符点分 GUID（或 36 hex 首段）派生 18 字节 machine_id18."""
    if not isinstance(guid, str) or not guid.strip():
        raise ValueError('guid must be a non-empty string with a 36-hex (18-byte) first segment')
    first = guid.strip().split('.', 1)[0]
    if len(first) != 36:
        raise ValueError(f'guid first segment must be 36 hex chars (18 bytes), got {len(first)}')
    try:
        mid18 = bytes.fromhex(first)
    except ValueError as exc:
        raise ValueError('guid first segment is not valid hex') from exc
    if len(mid18) != 18:
        raise ValueError(f'machine_id18 must be 18 bytes, got {len(mid18)}')
    return mid18


def derive_keys(
    context_12b: bytes,
    dsid: int,
    machine_id18: bytes,
    header_4b: bytes = HEADER_4B,
) -> tuple[bytes, bytes, bytes]:
    """派生 H(20B)、mac_key(20B) 与 AES-128 会话密钥 raw_k16(16B)."""
    if len(header_4b) != 4 or len(machine_id18) != 18 or len(context_12b) != 12:
        raise ValueError('header(4B), machine_id18(18B), context(12B) length mismatch')
    msg42 = header_4b + machine_id18 + struct.pack('>Q', dsid) + context_12b
    h20 = hashlib.sha1(msg42).digest()
    mac_key = bytes(a ^ b for a, b in zip(h20, MAC_KEY_MASK_20B))
    raw_k16 = ecb_encrypt(WB3_MASTER_KEY, h20[:16])
    return h20, mac_key, raw_k16


def build_plaintext_672(
    dsid: int,
    sync_type: int,
    in60: bytes,
    *,
    timestamp: Optional[int] = None,
    nonce4: Optional[bytes] = None,
    tlv8: Optional[bytes] = None,
    tlv9: Optional[bytes] = None,
    tlv10: Optional[bytes] = None,
    tlv11: Optional[bytes] = None,
    tlv12: bytes = TLV12_CONST16,
    tlv13: bytes = TLV13_CONST12,
    tlv_pads: Optional[list[bytes]] = None,
) -> bytes:
    """装配 14 条 16B 对齐 TLV，输出固定 672B 明文."""
    if len(in60) != 60:
        raise ValueError(f'in60 must be 60 bytes, got {len(in60)}')
    ts = int(time.time()) if timestamp is None else int(timestamp)
    n4 = os.urandom(4) if nonce4 is None else nonce4
    # TLV #8 经 12 份样本统计验证符合均匀随机分布，默认取 os.urandom(48)
    t8 = os.urandom(48) if tlv8 is None else tlv8
    # TLV #9 高 12B 为 0，低 4B 为建态 Unix 秒时间戳；动态默认取当前 ts
    t9 = struct.pack('>QQ', 0, ts) if tlv9 is None else tlv9
    # TLV #10 经 H1 线上对照实证纯随机 103B 已被 subPlaybackDispatch(302) 放行
    t10 = os.urandom(PROV_BLOB_DEFAULT_LEN) if tlv10 is None else tlv10
    # TLV #11 经 7 个独立建态样本反推为 t9 + 30 天（sync_type=303 时等于 ts）
    expiry_ts = ts if int(sync_type) == 303 else ts + FSI_EXPIRY_WINDOW_SECONDS
    t11 = struct.pack('>Q', expiry_ts) if tlv11 is None else tlv11
    if len(n4) != 4:
        raise ValueError(f'nonce4 must be 4 bytes, got {len(n4)}')
    if len(t8) != 48:
        raise ValueError(f'tlv8 must be 48 bytes, got {len(t8)}')
    if len(t9) != 16:
        raise ValueError(f'tlv9 must be 16 bytes, got {len(t9)}')
    if not (1 <= len(t10) <= 112):
        raise ValueError(f'tlv10 length must be in 1..112, got {len(t10)}')
    if len(t11) != 8:
        raise ValueError(f'tlv11 must be 8 bytes, got {len(t11)}')
    if len(tlv12) != 16:
        raise ValueError(f'tlv12 must be 16 bytes, got {len(tlv12)}')
    if not (1 <= len(tlv13) <= 16):
        raise ValueError(f'tlv13 length must be in 1..16, got {len(tlv13)}')

    values = [
        struct.pack('>I', sync_type),
        struct.pack('>Q', dsid),
        TLV2_CONST42,
        TLV3_CONST0,
        TLV4_VERSION,
        struct.pack('>Q', ts),
        in60,
        n4,
        t8,
        t9,
        t10,
        t11,
        tlv12,
        tlv13,
    ]
    if tlv_pads is not None and len(tlv_pads) != 14:
        raise ValueError(f'tlv_pads must have 14 entries, got {len(tlv_pads)}')

    chunks: list[bytes] = []
    for idx, ((_, tag, plen, _), val) in enumerate(zip(TLV_TAGS, values)):
        vlen = len(val)
        pad_len = plen - vlen
        if pad_len < 0:
            raise ValueError(f'TLV #{idx} value length {vlen} exceeds plen {plen}')
        if tlv_pads is not None:
            pad = tlv_pads[idx]
            if len(pad) != pad_len:
                raise ValueError(f'TLV #{idx} pad length mismatch: expected {pad_len}, got {len(pad)}')
        else:
            pad = os.urandom(pad_len)
        chunks.append(tag + struct.pack('>II', plen, vlen) + val + pad)

    plain = b''.join(chunks)
    assert len(plain) == 672, f'plain length={len(plain)}'
    return plain


def build_bootstrap_plaintext_592(
    dsid: int,
    sync_type: int,
    in60: bytes,
    *,
    timestamp: Optional[int] = None,
    nonce4: Optional[bytes] = None,
    tlv8: Optional[bytes] = None,
    tlv_pads: Optional[list[bytes]] = None,
) -> bytes:
    """装配无既有 sids 时的 592B 引导 sbsync 明文."""
    if len(in60) != 60:
        raise ValueError(f'in60 must be 60 bytes, got {len(in60)}')
    ts = int(time.time()) if timestamp is None else int(timestamp)
    n4 = os.urandom(4) if nonce4 is None else nonce4
    t8 = os.urandom(48) if tlv8 is None else tlv8
    if len(n4) != 4:
        raise ValueError(f'nonce4 must be 4 bytes, got {len(n4)}')
    if len(t8) != 48:
        raise ValueError(f'tlv8 must be 48 bytes, got {len(t8)}')
    values = [
        struct.pack('>I', sync_type),
        struct.pack('>Q', dsid),
        TLV2_CONST42,
        TLV3_CONST0,
        TLV4_VERSION,
        struct.pack('>Q', ts),
        in60,
        n4,
        t8,
        bytes(16),
        BOOTSTRAP_TLV10,
        bytes(8),
        TLV12_CONST16,
        BOOTSTRAP_TLV13,
    ]
    if tlv_pads is not None and len(tlv_pads) != 14:
        raise ValueError(f'tlv_pads must have 14 entries, got {len(tlv_pads)}')
    chunks: list[bytes] = []
    for idx, ((_, tag, default_plen, _), val) in enumerate(zip(TLV_TAGS, values)):
        plen = 32 if idx == 10 else default_plen
        vlen = len(val)
        pad_len = plen - vlen
        if pad_len < 0:
            raise ValueError(f'TLV #{idx} value length {vlen} exceeds plen {plen}')
        if tlv_pads is not None:
            pad = tlv_pads[idx]
            if len(pad) != pad_len:
                raise ValueError(f'TLV #{idx} pad length mismatch: expected {pad_len}, got {len(pad)}')
        else:
            pad = os.urandom(pad_len)
        chunks.append(tag + struct.pack('>II', plen, vlen) + val + pad)
    plain = b''.join(chunks)
    assert len(plain) == 592, f'plain length={len(plain)}'
    return plain


def _seal_sbsync(plain: bytes, dsid: int, machine_id18: bytes, context: bytes) -> bytes:
    if len(context) != 12:
        raise ValueError(f'context must be 12 bytes, got {len(context)}')
    if len(plain) % 16:
        raise ValueError(f'sbsync plaintext must be 16-byte aligned, got {len(plain)}')
    _, mac_key, raw_k16 = derive_keys(context, dsid=dsid, machine_id18=machine_id18)
    ciphertext = cbc_encrypt(raw_k16, INNER_IV_16B, plain)
    body = HEADER_4B + context + ciphertext
    mac20 = hmac.new(mac_key, body, hashlib.sha1).digest()
    return body + mac20


def generate_sbsync(
    dsid: int,
    sync_type: int,
    in60: bytes,
    machine_id18: bytes,
    context: Optional[bytes] = None,
    tlv8: Optional[bytes] = None,
    tlv10: Optional[bytes] = None,
    *,
    timestamp: Optional[int] = None,
    nonce4: Optional[bytes] = None,
    tlv9: Optional[bytes] = None,
    tlv11: Optional[bytes] = None,
    tlv12: bytes = TLV12_CONST16,
    tlv13: bytes = TLV13_CONST12,
    tlv_pads: Optional[list[bytes]] = None,
    bootstrap: bool = False,
) -> bytes:
    """生成完整 sbsync 输出包（普通 708B，或 ``bootstrap=True`` 时 628B 引导包）."""
    ctx = os.urandom(12) if context is None else context
    if bootstrap:
        plain = build_bootstrap_plaintext_592(
            dsid=dsid,
            sync_type=sync_type,
            in60=in60,
            timestamp=timestamp,
            nonce4=nonce4,
            tlv8=tlv8,
            tlv_pads=tlv_pads,
        )
    else:
        plain = build_plaintext_672(
            dsid=dsid,
            sync_type=sync_type,
            in60=in60,
            timestamp=timestamp,
            nonce4=nonce4,
            tlv8=tlv8,
            tlv9=tlv9,
            tlv10=tlv10,
            tlv11=tlv11,
            tlv12=tlv12,
            tlv13=tlv13,
            tlv_pads=tlv_pads,
        )
    pkt = _seal_sbsync(plain, dsid=dsid, machine_id18=machine_id18, context=ctx)
    assert len(pkt) == (628 if bootstrap else 708)
    return pkt


def parse_plaintext_672(plain_672b: bytes) -> list[dict]:
    """解析 672B 明文中的 14 条 16B 对齐 TLV（保留实际 vlen 与 pad）."""
    if len(plain_672b) != 672:
        raise ValueError(f'plain_672b must be 672 bytes, got {len(plain_672b)}')
    return _parse_plaintext_tlvs(plain_672b, bootstrap=False)


def parse_bootstrap_plaintext_592(plain_592b: bytes) -> list[dict]:
    """解析 592B 引导 sbsync 明文中的 14 条 TLV."""
    if len(plain_592b) != 592:
        raise ValueError(f'plain_592b must be 592 bytes, got {len(plain_592b)}')
    return _parse_plaintext_tlvs(plain_592b, bootstrap=True)


def _parse_plaintext_tlvs(plain: bytes, *, bootstrap: bool) -> list[dict]:
    out = []
    off = 0
    for idx, (name, exp_tag, default_plen, default_vlen) in enumerate(TLV_TAGS):
        if off + 16 > len(plain):
            raise ValueError(f'TLV #{idx} header exceeds {len(plain)}B plaintext at offset {off}')
        tag = plain[off:off + 8]
        plen, vlen = struct.unpack('>II', plain[off + 8:off + 16])
        if vlen > plen or off + 16 + plen > len(plain):
            raise ValueError(f'TLV #{idx} invalid lengths plen={plen} vlen={vlen} at offset {off}')
        val = plain[off + 16:off + 16 + vlen]
        pad = plain[off + 16 + vlen:off + 16 + plen]
        exp_plen = 32 if bootstrap and idx == 10 else default_plen
        exp_vlen = default_vlen
        if bootstrap:
            if idx == 10:
                exp_vlen = len(BOOTSTRAP_TLV10)
            elif idx == 13:
                exp_vlen = len(BOOTSTRAP_TLV13)
        out.append({
            'idx': idx,
            'name': name,
            'tag_ok': (tag == exp_tag),
            'plen_ok': (plen == exp_plen),
            'vlen_default_ok': (vlen == exp_vlen),
            'plen': plen,
            'vlen': vlen,
            'val': val,
            'pad': pad,
        })
        off += 16 + plen
    if off != len(plain):
        raise ValueError(f'TLV total offset mismatch: {off}')
    return out


def decrypt_sbsync(
    pkt_708b: bytes,
    dsid: int,
    machine_id18: bytes,
) -> dict:
    """离线校验 MAC 并解密 628/708B sbsync 包，返回 14 条 TLV 明文结构."""
    if len(pkt_708b) not in (628, 708):
        raise ValueError(f'packet must be 628 or 708 bytes, got {len(pkt_708b)}')
    bootstrap = len(pkt_708b) == 628
    hdr = pkt_708b[:4]
    ctx = pkt_708b[4:16]
    ct = pkt_708b[16:-20]
    mac20 = pkt_708b[-20:]
    h20, mac_key, raw_k16 = derive_keys(ctx, dsid=dsid, machine_id18=machine_id18, header_4b=hdr)
    exp_mac = hmac.new(mac_key, pkt_708b[:-20], hashlib.sha1).digest()
    mac_ok = (exp_mac == mac20)
    plaintext = cbc_decrypt(raw_k16, INNER_IV_16B, ct)
    if mac_ok:
        tlvs = _parse_plaintext_tlvs(plaintext, bootstrap=bootstrap)
    else:
        try:
            tlvs = _parse_plaintext_tlvs(plaintext, bootstrap=bootstrap)
        except ValueError:
            tlvs = []
    return {
        'header_ok': (hdr == HEADER_4B),
        'mac_ok': mac_ok,
        'context': ctx,
        'h20': h20,
        'mac_key': mac_key,
        'raw_k16': raw_k16,
        'plain672': plaintext,
        'plaintext': plaintext,
        'tlvs': tlvs,
    }
