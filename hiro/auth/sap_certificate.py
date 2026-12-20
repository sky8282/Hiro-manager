"""SAP X.509 certificate chain container parsing and RSA key parameter extraction."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey


@dataclass(frozen=True)
class CertificateParameters:
    """2048-bit RSA modulus and 8-byte serial identifier from a leaf SAP certificate."""

    modulus: bytes
    identifier: bytes


def split_chain(data: bytes):
    """Split a version-1 SAP certificate container into DER certificates and trailing bytes."""
    # Container: version=1 | count | (u32 len + DER)* | optional trailing bytes.
    if len(data) < 6 or data[0] != 1:
        raise ValueError('unsupported SAP certificate container')
    count = data[1]
    if count == 0 or count > 8:
        raise ValueError('unsupported SAP certificate count')
    offset = 2
    chain = []
    for _ in range(count):
        if len(data) - offset < 4:
            raise ValueError('truncated certificate length')
        length = int.from_bytes(data[offset:offset + 4], 'big')
        offset += 4
        if length == 0 or length > len(data) - offset:
            raise ValueError('truncated certificate data')
        chain.append(data[offset:offset + length])
        offset += length
    return chain, data[offset:]


def certificate_parameters(data: bytes) -> CertificateParameters:
    """Validate the leaf RSA-2048 SAP certificate and extract its modulus and identifier."""
    chain, _ = split_chain(data)
    leaf = x509.load_der_x509_certificate(chain[-1])
    public_key = leaf.public_key()
    if not isinstance(public_key, RSAPublicKey):
        raise ValueError('SAP certificate key must be RSA')
    numbers = public_key.public_numbers()
    if numbers.e != 65537:
        raise ValueError('unsupported SAP certificate exponent')
    modulus = numbers.n
    if modulus.bit_length() != 2048:
        raise ValueError('SAP certificate key must be 2048-bit')
    modulus_bytes = modulus.to_bytes(256, 'big')
    serial = leaf.serial_number
    serial_bytes = serial.to_bytes((serial.bit_length() + 7) // 8 or 1, 'big')
    if len(serial_bytes) < 8:
        serial_bytes = bytes(8 - len(serial_bytes)) + serial_bytes
    return CertificateParameters(modulus=modulus_bytes, identifier=serial_bytes[:8])
