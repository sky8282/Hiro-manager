"""SAP session lifecycle: initial RSA-OAEP setup request, reply decoding, and signing."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .sap_certificate import certificate_parameters
from .sap_core import KeyMaterialParameters
from .sap_initial import (
    assemble_initial_request,
    encode_initial_oaep,
    encrypt_initial_payload,
    rsa_public,
)
from .sap_session import DECODER_CONSTANTS, decode_session_keys, mac_parameters
from .sap_signing import sign_request
from .tables_gen import TABLES

REPLY_LEN = 1428
MATERIAL_LEN = 1248
TICKET_OFFSET = 1269
PROFILE_CERT_LEN = 256

PAYLOAD_PADDING = bytes(TABLES['sap/data/session.hpp:payload_padding'])
PROFILE_PATTERN = bytes(TABLES['sap/session_blob.hpp:pattern'])


@dataclass(frozen=True)
class SapEntropy:
    """Caller-supplied or OS-random entropy buffers for a SAP session handshake."""

    initial: bytes
    profile: bytes
    certificate: bytes

    @classmethod
    def random(cls) -> 'SapEntropy':
        """Generate fresh OS-random entropy buffers for SAP initialization."""
        certificate = bytearray(os.urandom(16))
        for index, byte in enumerate(certificate):
            while byte == 0:
                byte = os.urandom(1)[0]
                certificate[index] = byte
        return cls(initial=os.urandom(104), profile=os.urandom(33), certificate=bytes(certificate))


def make_profile_info(entropy: bytes) -> bytes:
    """Slice a 16..32-byte profile info buffer from 33 bytes of entropy."""
    if len(entropy) != 33:
        raise ValueError('expected SAP profile entropy33')
    return entropy[:16 + entropy[32] % 17]


def make_profile_certificate() -> bytes:
    """Build the 256-byte SAP profile certificate blob from the repeating pattern."""
    return bytes(PROFILE_PATTERN[index % len(PROFILE_PATTERN)] for index in range(PROFILE_CERT_LEN))


def make_session_blob(certificate: bytes, profile_info: bytes, profile_key: bytes,
                      server_ticket: bytes, device_type: int = 66) -> bytes:
    """Assemble and pad the SAP session blob carried in subsequent request signatures."""
    if len(certificate) != PROFILE_CERT_LEN:
        raise ValueError('expected a 256-byte profile certificate')
    if not 16 <= len(profile_info) <= 32:
        raise ValueError('profile info must be 16..32 bytes')
    if len(profile_key) != 16:
        raise ValueError('profile key must be 16 bytes')
    if len(server_ticket) != 159:
        raise ValueError('server ticket must be 159 bytes')
    from .adi_core import aes_block_encrypt
    size = (432 + len(profile_info) + 15) & ~15
    out = bytearray(size)
    cursor = 0

    def append(value: bytes) -> None:
        nonlocal cursor
        out[cursor:cursor + len(value)] = value
        cursor += len(value)

    def append_length(value: int) -> None:
        nonlocal cursor
        out[cursor:cursor + 4] = value.to_bytes(4, 'big')
        cursor += 4

    out[cursor] = 3
    cursor += 1
    append_length(device_type)
    append_length(len(certificate))
    append(certificate)
    append_length(len(profile_info))
    append(aes_block_encrypt(profile_key, profile_info[:16]))
    append(profile_info[16:])
    append_length(len(server_ticket))
    append(server_ticket)
    return bytes(out)


class SapSession:
    """Stateful SAP handshake and request-signing session."""

    def __init__(self, certificate_container: bytes, entropy: SapEntropy | None = None,
                 device_type: int = 66) -> None:
        entropy = entropy or SapEntropy.random()
        parameters = certificate_parameters(certificate_container)
        if len(entropy.initial) != 104:
            raise ValueError('SAP entropy must carry 104 initial bytes')
        data = entropy.initial
        self.device_type = device_type
        self.identifier = parameters.identifier
        self.loader = data[56:72]
        self.setup_nonce = data[72:88]
        self.profile = make_profile_info(entropy.profile)
        self.certificate = make_profile_certificate()
        oaep = encode_initial_oaep(data[:36], data[36:56])
        rsa_block = rsa_public(oaep, parameters.modulus)
        ciphertext = encrypt_initial_payload(
            self.loader, self.setup_nonce, PAYLOAD_PADDING, data[:16], data[88:104], device_type,
        )
        self.request = assemble_initial_request(
            parameters.identifier, rsa_block, data[88:104], ciphertext, data[16:36],
        )
        self.mac = b''
        self.blob = b''

    def ready(self) -> bool:
        """Return ``True`` once ``finish()`` has established the SAP session blob."""
        return bool(self.blob)

    def finish(self, reply: bytes) -> None:
        """Process the 1428-byte SAP setup reply and establish signing keys and blob."""
        if self.ready():
            raise ValueError('SAP session is already completed')
        if len(reply) != REPLY_LEN or reply[0] != 2:
            raise ValueError('unsupported SAP setup reply framing')
        if reply[17] != 0 or reply[18] != 0 or reply[19] != 4 or reply[20] != 0xE0:
            raise ValueError('unsupported SAP setup reply framing')
        loader = KeyMaterialParameters(
            key=self.loader,
            iv=reply[1:17],
            input_mask=DECODER_CONSTANTS[0:16],
            output_mask=DECODER_CONSTANTS[16:32],
        )
        position_mask = DECODER_CONSTANTS[32:48]
        parameters = mac_parameters(DECODER_CONSTANTS)
        pair_masks = DECODER_CONSTANTS[596:596 + 2304]
        mac, profile_key = decode_session_keys(
            reply[21:21 + MATERIAL_LEN], loader, position_mask, parameters, pair_masks,
            self.setup_nonce,
        )
        self.mac = mac
        self.blob = make_session_blob(
            self.certificate, self.profile, profile_key, reply[TICKET_OFFSET:], self.device_type,
        )

    def sign(self, body: bytes, nonce: bytes | None = None) -> bytes:
        """Sign a request ``body`` with the established SAP session key and blob."""
        if not self.ready():
            raise ValueError('SAP session is not established')
        return sign_request(self.mac, nonce or os.urandom(16), self.blob, body)
