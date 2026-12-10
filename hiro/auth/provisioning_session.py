"""Store provisioning session state machine, challenge verification, and parameter parsing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .adi_core import aes_block_encrypt
from .adi_state import PROFILE_GRANDSLAM, PROFILE_STORE, StateBody
from .parameters import Reader
from .provisioning import (
    ResponseKeyParameters,
    SpimParameters,
    MatrixCodec,
    MatrixColumn,
    decode_response_key,
    decode_spim_material,
    decrypt_authenticated_end_packet,
    verify_end_packet,
)
from .provisioning_hardware import make_provisioning_hardware_digest
from .provisioning_messages import BodyEntropy, CipherParameters, encrypt_input, make_body
from .tables_gen import TABLES

STORE_PACKET_LEN = 260
CHALLENGE_MIN = 324


def _linear_map(reader: Reader) -> bytes:
    return reader.read(8)


def _matrix_codec(reader: Reader) -> MatrixCodec:
    offset = reader.byte()
    basis_offset = reader.read(8)
    columns = []
    for _ in range(8):
        source_byte = reader.byte()
        row_mask = reader.byte()
        column_map = reader.read(8)
        columns.append(MatrixColumn(source_byte=source_byte, row_mask=row_mask, column_map=column_map))
    return MatrixCodec(offset=offset, basis_offset=basis_offset, columns=tuple(columns))


def _response_key(reader: Reader) -> ResponseKeyParameters:
    codecs = tuple(_matrix_codec(reader) for _ in range(4))
    encoded = tuple(_linear_map(reader) for _ in range(4))
    decoded = tuple(_linear_map(reader) for _ in range(4))
    masks = reader.read(176)
    return ResponseKeyParameters(
        input_matrix_codecs=codecs,
        encoded_key_maps=encoded,
        decoded_key_maps=decoded,
        round_key_masks=masks,
    )


@dataclass(frozen=True)
class SelectorParameters:
    """AES-CBC key, IV, and input mask for provisioning selector encryption."""

    key: bytes
    iv: bytes
    input_mask: bytes


@dataclass(frozen=True)
class StartParameters:
    """Decoded provisioning start-request parameters."""

    selector: SelectorParameters
    hardware: bytes
    spim: SpimParameters
    response_key: ResponseKeyParameters
    hash_suffix: bytes
    digest_key: bytes


@dataclass(frozen=True)
class EndPacketParametersFull:
    """Decoded provisioning end-packet parameters including authentication key."""

    spim: SpimParameters
    response_key: ResponseKeyParameters
    key_derivation_key: bytes
    authentication_key: bytes


def parse_start_parameters() -> StartParameters:
    """Parse ``StartParameters`` from the static provisioning request parameter table."""
    reader = Reader(TABLES['adi/parameters.cpp:request_data'])
    selector = SelectorParameters(key=reader.read(16), iv=reader.read(16), input_mask=reader.read(16))
    hardware = reader.read(272)
    spim = SpimParameters(key=reader.read(16), iv=reader.read(16))
    response_key = _response_key(reader)
    hash_suffix = reader.read(24)
    digest_key = reader.read(16)
    if reader.cursor != 988:
        raise ValueError('request parameters do not match the documented layout')
    return StartParameters(
        selector=selector,
        hardware=hardware,
        spim=spim,
        response_key=response_key,
        hash_suffix=hash_suffix,
        digest_key=digest_key,
    )


def parse_selector_source() -> tuple:
    """Return the ``(source_key, source_iv)`` pair from the request parameter table."""
    data = TABLES['adi/parameters.cpp:request_data']
    if len(data) != 1020:
        raise ValueError('request_data must be 1020 bytes')
    return bytes(data[988:1004]), bytes(data[1004:1020])


def parse_end_parameters() -> EndPacketParametersFull:
    """Parse ``EndPacketParametersFull`` from the static provisioning end parameter table."""
    reader = Reader(TABLES['adi/parameters.cpp:end_data'])
    spim = SpimParameters(key=reader.read(16), iv=reader.read(16))
    response_key = _response_key(reader)
    key_derivation = reader.read(16)
    authentication = reader.read(16)
    if reader.cursor != len(reader.data):
        raise ValueError('end parameters have unread bytes')
    return EndPacketParametersFull(
        spim=spim,
        response_key=response_key,
        key_derivation_key=key_derivation,
        authentication_key=authentication,
    )


@dataclass(frozen=True)
class ChallengeFields:
    """Slices extracted from a server SPIM provisioning challenge."""

    encrypted_material: bytes
    encrypted_digest_parameter: bytes
    echoed_server_field: bytes


def read_challenge_fields(spim: bytes) -> ChallengeFields:
    """Validate and slice a server SPIM challenge into ``ChallengeFields``."""
    if len(spim) < CHALLENGE_MIN:
        raise ValueError('provisioning challenge is truncated')

    def word(offset: int) -> int:
        return int.from_bytes(spim[offset:offset + 4], 'big')

    if word(0) != 4 or word(4) != 240 or word(264) != 52 or word(268) != 4:
        raise ValueError('unsupported provisioning challenge field layout')
    return ChallengeFields(
        encrypted_material=spim[8:248],
        encrypted_digest_parameter=spim[248:264],
        echoed_server_field=spim[264:324],
    )


def verify_challenge(spim: bytes, authentication_key: bytes) -> bool:
    """Verify the length, layout markers, and MAC tag of a 347-byte SPIM challenge."""
    if len(spim) != 347:
        return False

    def word(offset: int) -> int:
        return int.from_bytes(spim[offset:offset + 4], 'big')

    if (word(0) != 4 or word(4) != 240 or word(264) != 52 or word(268) != 4
            or word(320) != 0xED9281D8):
        return False
    from .provisioning import transform_end_digest
    tag = transform_end_digest(hashlib.sha1(spim[4:324]).digest(), authentication_key)
    differences = 0
    for index in range(len(tag)):
        if 324 + index >= len(spim):
            return False
        differences |= tag[index] ^ spim[324 + index]
    return differences == 0


def take_selector_entropy(random_bytes: bytes) -> bytes:
    """Collect the first 32 nonzero bytes from ``random_bytes`` for selector seeding."""
    accepted = bytearray()
    for value in random_bytes:
        if value != 0:
            accepted.append(value)
            if len(accepted) == 32:
                return bytes(accepted)
    raise ValueError('provisioning selector needs 32 nonzero random bytes')


def make_selector_input(random_bytes: bytes, source_key: bytes, source_iv: bytes, input_mask: bytes) -> bytes:
    """Encrypt and mask 32 nonzero random bytes into a provisioning selector input."""
    parameters = CipherParameters(key=source_key, iv=source_iv, input_mask=bytes(16))
    output = bytearray(encrypt_input(random_bytes, parameters))
    for index in range(len(output)):
        output[index] ^= input_mask[index % 16]
    return bytes(output)


def hardware_tag(hardware_hash: bytes, parameters: bytes) -> bytes:
    """Compute the 20-byte encrypted hardware binding tag from ``hardware_hash``."""
    if len(parameters) != 272:
        raise ValueError('hardware parameters must be 272 bytes')
    digest = bytearray(make_provisioning_hardware_digest(hardware_hash, parameters[:256]))
    encrypted = aes_block_encrypt(parameters[256:272], bytes(digest[:16]))
    digest[:16] = encrypted
    return bytes(digest)


def make_start_body(selector_input: bytes, hardware_hash: bytes, entropy: BodyEntropy, dsid: int,
                    seconds: int, parameters: StartParameters, platform: int = 2) -> bytes:
    """Build the 160-byte provisioning start body with encrypted selector and hardware tag."""
    encrypted = encrypt_input(selector_input, CipherParameters(
        key=parameters.selector.key, iv=parameters.selector.iv, input_mask=parameters.selector.input_mask,
    ))
    tag = hardware_tag(hardware_hash, parameters.hardware)
    return make_body(encrypted, tag, entropy, dsid, seconds, platform)


class StoreProvisioningSession:
    """Single store provisioning exchange: SPIM challenge in, CPIM out, PTM finish in."""

    def __init__(self, challenge: bytes, selector_random: bytes, hardware_hash: bytes,
                 entropy: BodyEntropy, nonce: bytes, seconds: int) -> None:
        if len(nonce) != 16 or len(hardware_hash) != 20:
            raise ValueError('nonce must be 16 bytes and the hardware hash 20 bytes')
        start = parse_start_parameters()
        source_key, source_iv = parse_selector_source()
        selected = take_selector_entropy(selector_random)
        selector_input = make_selector_input(selected, source_key, source_iv, start.selector.input_mask)
        self.challenge = bytes(challenge)
        self.start_body = make_start_body(selector_input, hardware_hash, entropy, -1, seconds, start, 2)
        fields = read_challenge_fields(self.challenge)
        material = decode_spim_material(fields.encrypted_material, start.spim)
        response_key = decode_response_key(material, start.response_key)
        previous = bytes(nonce)
        cipher = bytearray(144)
        for offset in range(0, 144, 16):
            block = bytes(previous[i] ^ self.start_body[offset + i] for i in range(16))
            previous = aes_block_encrypt(response_key, block)
            cipher[offset:offset + 16] = previous
        from .provisioning_messages import decrypt_digest_parameter
        parameter = decrypt_digest_parameter(fields.encrypted_digest_parameter, start.digest_key)
        tag = hashlib.sha256(bytes(cipher) + parameter + start.hash_suffix).digest()
        packet = bytearray(STORE_PACKET_LEN)
        packet[3] = 4
        packet[4:20] = nonce
        packet[23] = 144
        packet[24:168] = cipher
        packet[168:200] = tag
        packet[200:260] = fields.echoed_server_field
        self.packet = bytes(packet)

    def request(self) -> bytes:
        """Return the 260-byte provisioning packet to submit in ``finish-provisioning``."""
        return self.packet

    def finish(self, ptm: bytes, trust_key: bytes) -> StateBody:
        """Verify the PTM response and return the resulting store ``StateBody``."""
        end = parse_end_parameters()
        if not verify_end_packet(ptm, end.authentication_key):
            raise ValueError('PTM packet framing or authentication is invalid')
        payload = decrypt_authenticated_end_packet(
            self.challenge[8:248], ptm, trust_key,
            _end_packet_parameters(end),
        )
        if len(payload) != 320:
            raise ValueError('unsupported store provisioning payload length')
        if int.from_bytes(payload[0:4], 'big') != 272 or int.from_bytes(payload[276:280], 'big') != 32:
            raise ValueError('unsupported store provisioning payload fields')
        difference = 0
        for index in range(32):
            difference |= self.start_body[40 + index] ^ payload[280 + index]
        if difference:
            raise ValueError('store response belongs to a different start session')
        return StateBody(
            profile=PROFILE_STORE,
            profile_data=self.start_body[72:132],
            secondary=payload[4:276],
            encrypted_seed=self.start_body[4:36],
            extra_data=bytes(8),
        )


def _end_packet_parameters(end: EndPacketParametersFull):
    from .provisioning import EndPacketParameters, EndParameters
    return EndPacketParameters(
        payload=EndParameters(
            spim=end.spim,
            response_key=end.response_key,
            key_derivation_key=end.key_derivation_key,
        ),
        authentication_key=end.authentication_key,
    )


GSA_PACKET_LEN = 276
PLATFORM_MAC = 1
PLATFORM_WINDOWS = 2
PLATFORM_ANDROID = 4
SUPPORTED_GSA_PLATFORMS = (PLATFORM_MAC, PLATFORM_WINDOWS, PLATFORM_ANDROID)
_GSA_SECONDARY_SIZES = {
    PLATFORM_MAC: 400,
    PLATFORM_WINDOWS: 208,
    PLATFORM_ANDROID: 384,
}


class GrandSlamProvisioningSession:
    """Stateful GrandSlam (Mac/Windows/Android) ADI provisioning session (276-byte CPIM)."""

    def __init__(
        self,
        challenge: bytes,
        selector_random: bytes,
        hardware_hash: bytes,
        entropy: BodyEntropy,
        nonce: bytes,
        seconds: int,
        *,
        platform: int = PLATFORM_WINDOWS,
    ) -> None:
        if platform not in SUPPORTED_GSA_PLATFORMS:
            raise ValueError('unsupported GrandSlam provisioning platform: %r' % (platform,))
        if len(nonce) != 16 or len(hardware_hash) != 20:
            raise ValueError('nonce must be 16 bytes and the hardware hash 20 bytes')
        end = parse_end_parameters()
        if not verify_challenge(challenge, end.authentication_key):
            raise ValueError('SPIM challenge framing or authentication is invalid')
        start = parse_start_parameters()
        source_key, source_iv = parse_selector_source()
        selected = take_selector_entropy(selector_random)
        selector_input = make_selector_input(selected, source_key, source_iv, start.selector.input_mask)
        self.challenge = bytes(challenge)
        self.platform = int(platform)
        self.start_body = make_start_body(
            selector_input, hardware_hash, entropy, -2, seconds, start, self.platform
        )
        fields = read_challenge_fields(self.challenge)
        material = decode_spim_material(fields.encrypted_material, start.spim)
        response_key = decode_response_key(material, start.response_key)
        previous = bytes(nonce)
        cipher = bytearray(160)
        for offset in range(0, 160, 16):
            block = bytes(previous[i] ^ self.start_body[offset + i] for i in range(16))
            previous = aes_block_encrypt(response_key, block)
            cipher[offset:offset + 16] = previous
        from .provisioning_messages import decrypt_digest_parameter
        parameter = decrypt_digest_parameter(fields.encrypted_digest_parameter, start.digest_key)
        tag = hashlib.sha256(bytes(cipher) + parameter + start.hash_suffix).digest()
        packet = bytearray(GSA_PACKET_LEN)
        packet[3] = 5
        packet[4:20] = nonce
        packet[23] = 160
        packet[24:184] = cipher
        packet[184:216] = tag
        packet[216:276] = fields.echoed_server_field
        self.packet = bytes(packet)

    def request(self) -> bytes:
        """Return the 276-byte CPIM provisioning packet for ``midFinishProvisioning``."""
        return self.packet

    def finish(self, ptm: bytes, trust_key: bytes) -> StateBody:
        """Verify the PTM response and return the resulting GrandSlam ``StateBody``."""
        end = parse_end_parameters()
        if not verify_end_packet(ptm, end.authentication_key):
            raise ValueError('PTM packet framing or authentication is invalid')
        payload = decrypt_authenticated_end_packet(
            self.challenge[8:248], ptm, trust_key,
            _end_packet_parameters(end),
        )
        platform = int.from_bytes(self.start_body[144:148], 'big')
        secondary_size = _GSA_SECONDARY_SIZES.get(platform)
        if secondary_size is None or len(payload) != secondary_size + 48:
            raise ValueError('unsupported GrandSlam provisioning payload length')
        if (
            int.from_bytes(payload[0:4], 'big') != secondary_size
            or int.from_bytes(payload[secondary_size + 4:secondary_size + 8], 'big') != 32
        ):
            raise ValueError('unsupported GrandSlam provisioning payload fields')
        difference = 0
        for index in range(32):
            difference |= self.start_body[40 + index] ^ payload[secondary_size + 8 + index]
        if difference:
            raise ValueError('GrandSlam response belongs to a different start session')
        return StateBody(
            profile=PROFILE_GRANDSLAM,
            profile_data=self.start_body[72:132],
            secondary=payload[4:4 + secondary_size],
            encrypted_seed=self.start_body[4:36],
            extra_data=bytes(8),
        )