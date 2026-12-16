# shorlint:ignore-file
"""Identify the algorithm and size of key material (PEM, DER, OpenSSH) without dependencies."""
from __future__ import annotations

import base64
import binascii
import re
import struct
from typing import List, Optional, Tuple

# (DER-encoded OID including tag and length, algorithm id, parameter)
_KEY_OIDS: List[Tuple[bytes, str, Optional[str]]] = [
    (bytes.fromhex("06092a864886f70d010101"), "rsa", None),
    (bytes.fromhex("06092a864886f70d01010a"), "rsa-sign", None),       # RSASSA-PSS key
    (bytes.fromhex("06072a8648ce3d0201"), "ec", None),
    (bytes.fromhex("06072a8648ce380401"), "dsa", None),
    (bytes.fromhex("06092a864886f70d010301"), "dh", None),
    (bytes.fromhex("06032b6570"), "eddsa", "Ed25519"),
    (bytes.fromhex("06032b6571"), "eddsa", "Ed448"),
    (bytes.fromhex("06032b656e"), "x25519", "X25519"),
    (bytes.fromhex("06032b656f"), "x25519", "X448"),
    (bytes.fromhex("0609608648016503040401"), "ml-kem", "512"),
    (bytes.fromhex("0609608648016503040402"), "ml-kem", "768"),
    (bytes.fromhex("0609608648016503040403"), "ml-kem", "1024"),
    (bytes.fromhex("0609608648016503040311"), "ml-dsa", "44"),
    (bytes.fromhex("0609608648016503040312"), "ml-dsa", "65"),
    (bytes.fromhex("0609608648016503040313"), "ml-dsa", "87"),
]
_CURVE_OIDS = [
    (bytes.fromhex("06082a8648ce3d030107"), "P-256"),
    (bytes.fromhex("06052b81040021"), "P-224"),
    (bytes.fromhex("06052b81040022"), "P-384"),
    (bytes.fromhex("06052b81040023"), "P-521"),
    (bytes.fromhex("06052b8104000a"), "secp256k1"),
]
_RSA_OID = _KEY_OIDS[0][0]

PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]+?)-----")
SSH_PUBKEY = re.compile(
    r"(?<![\w-])(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))"
    r"\s+(AAAA[0-9A-Za-z+/]+={0,3})")

# PEM labels that name the algorithm outright.
_LABELS = {
    "RSA PRIVATE KEY": "rsa", "RSA PUBLIC KEY": "rsa", "EC PRIVATE KEY": "ec",
    "EC PARAMETERS": "ec", "DSA PRIVATE KEY": "dsa", "DH PARAMETERS": "dh",
    "X9.42 DH PARAMETERS": "dh",
}
_GENERIC_LABELS = {
    "PRIVATE KEY", "PUBLIC KEY", "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE",
    "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST", "OPENSSH PRIVATE KEY",
}
_SSH_TYPES = [
    (b"ssh-rsa", "rsa-sign", None), (b"ssh-dss", "dsa", None),
    (b"ssh-ed25519", "eddsa", "Ed25519"),
    (b"ecdsa-sha2-nistp256", "ecdsa", "P-256"), (b"ecdsa-sha2-nistp384", "ecdsa", "P-384"),
    (b"ecdsa-sha2-nistp521", "ecdsa", "P-521"),
]


def _tlv(buf: bytes, i: int) -> Tuple[int, int, int]:
    """Read one DER element at i -> (tag, content_start, content_end)."""
    tag = buf[i]
    length = buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + length > len(buf):
        raise ValueError("truncated DER")
    return tag, i, i + length


def _modulus_bits_at(der: bytes, i: int) -> Optional[int]:
    """i points at an RSAPublicKey / RSAPrivateKey SEQUENCE; return the modulus size."""
    tag, start, _ = _tlv(der, i)
    if tag != 0x30:
        return None
    tag, s, e = _tlv(der, start)
    if tag != 0x02:
        return None
    if e - s == 1 and der[s] == 0:          # RSAPrivateKey starts with version 0
        tag, s, e = _tlv(der, e)
        if tag != 0x02:
            return None
    return int.from_bytes(der[s:e], "big").bit_length()


def rsa_bits(der: bytes, typed: bool = False) -> Optional[int]:
    """Modulus size of an RSA key inside DER. typed=True means bare PKCS#1 (no OID wrapper)."""
    try:
        if typed:
            return _modulus_bits_at(der, 0)
        at = der.find(_RSA_OID)
        if at < 0:
            return None
        i = at + len(_RSA_OID)
        if der[i:i + 2] == b"\x05\x00":      # NULL parameters
            i += 2
        tag, start, _ = _tlv(der, i)
        if tag == 0x03:                      # BIT STRING (public key): skip unused-bits byte
            return _modulus_bits_at(der, start + 1)
        if tag == 0x04:                      # OCTET STRING (PKCS#8 private key)
            return _modulus_bits_at(der, start)
    except (ValueError, IndexError):
        pass
    return None


def classify_der(der: bytes) -> Optional[Tuple[str, Optional[str]]]:
    """Return (algorithm id, parameter) for the first public-key algorithm found in DER."""
    best = None
    for oid, algo, param in _KEY_OIDS:
        at = der.find(oid)
        if at >= 0 and (best is None or at < best[0]):
            best = (at, algo, param)
    if best is None:
        return None
    _, algo, param = best
    if algo == "rsa":
        bits = rsa_bits(der)
        param = str(bits) if bits else None
    elif algo == "ec":
        for oid, curve in _CURVE_OIDS:
            if oid in der:
                param = curve
                break
    return algo, param


def _openssh_private(blob: bytes) -> Optional[Tuple[str, Optional[str]]]:
    for needle, algo, param in sorted(_SSH_TYPES, key=lambda t: -len(t[0])):
        if needle in blob:
            if algo == "rsa-sign":
                bits = _ssh_rsa_bits(blob[blob.find(needle) - 4:])
                param = str(bits) if bits else None
            return algo, param
    return None


def _ssh_rsa_bits(blob: bytes) -> Optional[int]:
    """blob = string 'ssh-rsa', mpint e, mpint n."""
    try:
        i = 0
        fields = []
        for _ in range(3):
            (n,) = struct.unpack(">I", blob[i:i + 4])
            if n > len(blob):
                return None
            fields.append(blob[i + 4:i + 4 + n])
            i += 4 + n
        if fields[0] != b"ssh-rsa" or not fields[2]:
            return None
        return int.from_bytes(fields[2], "big").bit_length()
    except struct.error:
        return None


def _b64(text: str) -> Optional[bytes]:
    try:
        return base64.b64decode(re.sub(r"[^0-9A-Za-z+/=]", "", text) + "==", validate=False)
    except (binascii.Error, ValueError):
        return None


def classify_ssh_pubkey(keytype: str, b64: str) -> Tuple[str, Optional[str]]:
    for needle, algo, param in _SSH_TYPES:
        if needle.decode() == keytype:
            if algo == "rsa-sign":
                blob = _b64(b64)
                bits = _ssh_rsa_bits(blob) if blob else None
                param = str(bits) if bits else None
            return algo, param
    raise KeyError(keytype)


def classify_pem(label: str, body_lines: List[str]) -> Optional[Tuple[str, Optional[str]]]:
    """label is the text between BEGIN and the dashes; body_lines the base64 lines (may be empty)."""
    body = [l for l in body_lines if ":" not in l]      # drop legacy 'Proc-Type:' headers
    encrypted = len(body) != len(body_lines)
    der = _b64("".join(body)) if body else None
    if label in _LABELS:
        algo = _LABELS[label]
        param = None
        if der and not encrypted:
            if algo == "rsa":
                bits = rsa_bits(der, typed=True)
                param = str(bits) if bits else None
            elif algo == "ec":
                for oid, curve in _CURVE_OIDS:
                    if oid in der:
                        param = curve
                        break
        return algo, param
    if label in _GENERIC_LABELS and der:
        if label == "OPENSSH PRIVATE KEY":
            return _openssh_private(der)
        return classify_der(der)
    return None
