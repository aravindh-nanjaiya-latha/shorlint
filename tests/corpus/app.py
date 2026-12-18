import os
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # expect: Ed25519/reference
import nacl.signing
import paramiko

BUFFER = 2048


def make_keys():
    """Create keys. Older versions called RSA.generate(2048) here."""
    a = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # expect: RSA-3072/use
    b = ec.generate_private_key(ec.SECP256R1())  # expect: EC-P-256/use
    c = Ed25519PrivateKey.generate()  # expect: Ed25519/use
    d = nacl.signing.SigningKey.generate()  # expect: Ed25519/use
    e = paramiko.RSAKey.generate(bits=4096)  # expect: RSA-SIG-4096/use
    return a, b, c, d, e


def sign(private_key, data):
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA/use


def wrap(pub, secret):
    return pub.encrypt(secret, padding.OAEP(mgf=m, algorithm=h, label=None))  # expect: RSA-ENC/use


def tokens(claims, key, secret, tok):
    jwt.encode(claims, key, algorithm="RS256")  # expect: RSA-SIG/config
    jwt.decode(tok, key, algorithms=["ES256", "EdDSA"])  # expect: ECDSA-P-256/config, EdDSA/config
    jwt.encode(claims, secret, algorithm="HS256")


def unrelated(data, items):
    checksum = hashlib.sha256(data).hexdigest()
    token = secrets.token_bytes(32)
    # rsa.generate_private_key(65537, 1024) is what we used before
    record = {"ec": True, "dsa_enabled": False}
    elliptic_orbit = compute(256)
    return checksum, token, record, elliptic_orbit, items[2048]
