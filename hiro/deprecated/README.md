# Deprecated Modules (`hiro.deprecated`)

This package archives the GrandSlam (GSA) SRP authentication and PET (Password-Equivalent Token) store login modules that have been removed from the active Hiro CLI and runtime.

## Why Deprecated

Direct Android native password login (`hiro login`) replaces the two-leg GSA + PET workflow without requiring a separate main GSA device profile or macOS Accounts bag routing. To keep the product surface focused and maintainable, `--use-pet` and `--platform` have been removed from the CLI and runtime.

> Note: Device provisioning service discovery (`GSA_LOOKUP` in `hiro/auth/profile.py`) is unrelated to account GSA login and remains part of the active codebase.

## Contents

| Module | Original Location | Summary |
| --- | --- | --- |
| `hiro/deprecated/gsa.py` | `hiro/auth/gsa.py` | GrandSlam SRP client (`GrandSlamClient`), session blob decryption, and trusted-device / SMS two-factor handlers. |
| `hiro/deprecated/srp.py` | `hiro/auth/srp.py` | SRP-6a (2048-bit, SHA-256) client (`SrpClient`) and key derivation helpers used by `gsa.py`. |
| `hiro/deprecated/login_flow.py` | `hiro/login_flow.py` | Helpers (`extract_credentials`, `build_store_call`) for extracting `dsid` and PET tokens from GrandSlam responses. |
| `hiro/deprecated/pet_login.py` | Extracted from `hiro/auth/store.py`, `hiro/backends/port.py`, and `hiro/auth_types.py` | Standalone PET login pipeline (`login_with_pet`, `gsa_account_login`, `pet_store_login`, `AccountSession`, `build_identity_headers`, `resolve_store_platform`, `MACOS_BAG_URL`, `MACOS_USER_AGENT`, `PET_CLIENT_APPLICATION`). |

## Restoring or Calling Manually

These modules remain importable as standalone Python code and are covered by regression tests under `tests/deprecated/`. To run the archived two-leg GSA + PET flow from your own script:

```python
from pathlib import Path
from hiro.net import HttpClient
from hiro.deprecated import gsa_account_login, pet_store_login

http_client = HttpClient()
http = lambda url, body, headers, method="POST": http_client.request(method, url, headers=headers, body=body or None)

account = gsa_account_login(
    http,
    state_dir=Path("state/gsa"),
    store_state=Path("state/store"),
    email="you@example.com",
    password="your-password",
)
store_info = pet_store_login(
    http,
    state_dir=Path("state/gsa"),
    store_state=Path("state/store"),
    out=Path("state/store/store.json"),
    account=account,
    platform="auto",
)
```

For lower-level control over an existing `StoreClient`, call `hiro.deprecated.login_with_pet(client, email, dsid, pet, ...)`.
