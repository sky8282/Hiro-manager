"""SRP-6a (2048-bit, SHA-256) client and test-double server for GrandSlam login."""

from __future__ import annotations

import hashlib
import os

GROUP_PRIME_HEX = (
    'AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A1'
    '3DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B'
    '93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A43'
    '6C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB37861602790'
    '04E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE23'
    '6D525F54759B65E372FCD68EF20FA7111F9E4AFF73'
)

GROUP_PRIME = int(GROUP_PRIME_HEX, 16)
GENERATOR = 2


def encode_number(value: int) -> bytes:
    """Encode a non-negative integer as big-endian bytes without leading zero padding."""
    if value == 0:
        return b'\x00'
    return value.to_bytes((value.bit_length() + 7) // 8, 'big')


def sha256(*parts: bytes) -> bytes:
    """Compute the SHA-256 digest over concatenated byte ``parts``."""
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.digest()


def password_key(password: str, salt: bytes, iterations: int, hex_password: bool = False) -> bytes:
    """Derive the 32-byte PBKDF2-HMAC-SHA256 SRP password key."""
    if not password or len(password) > 4096 or not salt or len(salt) > 1024:
        raise ValueError('invalid password derivation input')
    if not 0 < iterations <= 1000000:
        raise ValueError('invalid password derivation iterations')
    hashed = hashlib.sha256(password.encode('utf-8')).digest()
    if hex_password:
        hashed = hashed.hex().encode('ascii')
    return hashlib.pbkdf2_hmac('sha256', hashed, salt, iterations, 32)


class SrpClient:
    """SRP-6a client ephemeral state and proof computation."""

    def __init__(self, secret: bytes | None = None) -> None:
        secret = secret or os.urandom(32)
        if len(secret) > 32:
            raise ValueError('SRP ephemeral must be at most 32 bytes')
        self.secret = secret
        self.a = int.from_bytes(secret, 'big')
        if self.a == 0:
            raise ValueError('invalid SRP ephemeral')
        self.public = pow(GENERATOR, self.a, GROUP_PRIME)

    def public_bytes(self) -> bytes:
        """Return the big-endian encoded client ephemeral public key ``A``."""
        return encode_number(self.public)

    def compute_proof(self, server_public: bytes, salt: bytes, iterations: int, username: str,
                      password: str, protocol: str = 's2k') -> tuple:
        """Compute ``(M1, M2, session_key)`` from the server SRP challenge."""
        if protocol not in ('s2k', 's2k_fo'):
            raise ValueError('invalid SRP challenge')
        server = int.from_bytes(server_public, 'big')
        if server % GROUP_PRIME == 0:
            raise ValueError('invalid SRP server public key')
        encoded_client = encode_number(self.public)
        encoded_server = encode_number(server)
        encoded_modulus = encode_number(GROUP_PRIME)
        padded_generator = bytearray(len(encoded_modulus))
        padded_generator[-1] = GENERATOR
        scrambling = int.from_bytes(sha256(encoded_client, encoded_server), 'big')
        if scrambling == 0:
            raise ValueError('invalid SRP scrambling parameter')
        multiplier = int.from_bytes(sha256(encoded_modulus, bytes(padded_generator)), 'big')
        derived = password_key(password, salt, iterations, protocol == 's2k_fo')
        password_hash = sha256(b':', derived)
        exponent = int.from_bytes(sha256(salt, password_hash), 'big')
        verifier = pow(GENERATOR, exponent, GROUP_PRIME)
        shared_base = (server - multiplier * verifier) % GROUP_PRIME
        shared_exponent = self.a + scrambling * exponent
        premaster = pow(shared_base, shared_exponent, GROUP_PRIME)
        session_key = sha256(encode_number(premaster))
        group_hash = sha256(encoded_modulus)
        generator_hash = sha256(bytes(padded_generator))
        mixed = bytes(a ^ b for a, b in zip(group_hash, generator_hash))
        username_hash = sha256(username.encode('utf-8'))
        client_proof = sha256(mixed, username_hash, salt, encoded_client, encoded_server, session_key)
        server_proof = sha256(encoded_client, client_proof, session_key)
        return client_proof, server_proof, session_key
