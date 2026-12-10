"""Helpers for extracting store-login credentials from GrandSlam responses."""

from __future__ import annotations

from typing import Any


def extract_credentials(result: dict) -> tuple[str, str] | None:
    """从认证响应字典里取出 (账号 id, 令牌)。"""
    if not isinstance(result, dict):
        return None

    dsid_raw: Any = result.get('DsPrsId')
    if dsid_raw is None or isinstance(dsid_raw, bool) or not isinstance(dsid_raw, (int, str)):
        return None
    dsid = str(dsid_raw)
    if not dsid:
        return None

    tokens: Any = result.get('t')
    if not isinstance(tokens, dict):
        return None

    def _extract_token(entry: Any) -> str | None:
        if not isinstance(entry, dict):
            return None
        # 主形状：t.<服务键>.token；少数响应会把令牌再包一层 pet。
        tok: Any = entry.get('token')
        if tok is None:
            nested: Any = entry.get('pet')
            if isinstance(nested, dict):
                tok = nested.get('token')
        if isinstance(tok, str) and tok:
            return tok
        return None

    # 优先匹配 PET 服务键（如 com.*.gs.idms.pet），其次回退到首个 com. 键。
    first_com_value: Any = None
    found_com = False
    pet_token: str | None = None
    for key, value in tokens.items():
        if not (isinstance(key, str) and key.startswith('com.')):
            continue
        if not found_com:
            first_com_value = value
            found_com = True
        if key.endswith('.pet'):
            candidate = _extract_token(value)
            if candidate is not None:
                pet_token = candidate
                break

    if pet_token is not None:
        return (dsid, pet_token)

    if not found_com:
        return None

    token = _extract_token(first_com_value)
    if token is None:
        return None

    return (dsid, token)


def build_store_call(result: dict, guid: str) -> dict | None:
    """组装下游调用所需的参数字典。"""
    if not isinstance(guid, str) or not guid:
        return None

    credentials = extract_credentials(result)
    if credentials is None:
        return None

    dsid, token = credentials
    return {'dsid': dsid, 'pet': token, 'guid': guid}