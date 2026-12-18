# shorlint:ignore-file  (this file is the rule catalogue, not a use of the algorithms)
"""Algorithm catalogue and detection rules."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

HIGH, MEDIUM, LOW = "high", "medium", "low"
CONFIDENCE_RANK = {LOW: 0, MEDIUM: 1, HIGH: 2}

KEM_ADVICE = "ML-KEM-768 (FIPS 203), ideally as a hybrid such as X25519MLKEM768"
SIG_ADVICE = "ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots"
ANY_ADVICE = "ML-KEM-768 for encryption/key exchange, ML-DSA-65 for signatures"


@dataclass(frozen=True)
class Algorithm:
    id: str
    name: str
    family: str
    primitive: str          # CycloneDX 1.6 algorithmProperties.primitive
    status: str             # vulnerable | safe | hybrid
    hndl: bool              # exposed to harvest-now-decrypt-later
    functions: Tuple[str, ...] = ()
    oid: Optional[str] = None
    advice: str = ""
    generic: bool = False   # family-level hit, dropped when a specific one is on the same line


def _a(*args, **kw) -> Algorithm:
    return Algorithm(*args, **kw)


ALGORITHMS: Dict[str, Algorithm] = {a.id: a for a in [
    # Broken by Shor's algorithm on a cryptographically relevant quantum computer.
    _a("rsa", "RSA", "rsa", "pke", "vulnerable", True, ("keygen",),
       "1.2.840.113549.1.1.1", ANY_ADVICE, generic=True),
    _a("rsa-enc", "RSA-ENC", "rsa", "pke", "vulnerable", True, ("encrypt", "decrypt"),
       "1.2.840.113549.1.1.1", KEM_ADVICE),
    _a("rsa-sign", "RSA-SIG", "rsa", "signature", "vulnerable", False, ("sign", "verify"),
       "1.2.840.113549.1.1.1", SIG_ADVICE),
    _a("ec", "EC", "ec", "unknown", "vulnerable", True, ("keygen",),
       "1.2.840.10045.2.1", ANY_ADVICE, generic=True),
    _a("ecdsa", "ECDSA", "ec", "signature", "vulnerable", False, ("sign", "verify"),
       "1.2.840.10045.2.1", SIG_ADVICE),
    _a("ecdh", "ECDH", "ec", "key-agree", "vulnerable", True, ("keygen",),
       "1.2.840.10045.2.1", KEM_ADVICE),
    _a("eddsa", "EdDSA", "eddsa", "signature", "vulnerable", False, ("sign", "verify"),
       "1.3.101.112", SIG_ADVICE),
    _a("x25519", "X25519", "x25519", "key-agree", "vulnerable", True, ("keygen",),
       "1.3.101.110", KEM_ADVICE),
    _a("dsa", "DSA", "dsa", "signature", "vulnerable", False, ("sign", "verify"),
       "1.2.840.10040.4.1", SIG_ADVICE),
    _a("dh", "DH", "dh", "key-agree", "vulnerable", True, ("keygen",),
       "1.2.840.113549.1.3.1", KEM_ADVICE),
    # Post-quantum and hybrid: recorded so the inventory shows migration progress.
    _a("ml-kem", "ML-KEM", "ml-kem", "kem", "safe", False, ("encapsulate", "decapsulate")),
    _a("ml-dsa", "ML-DSA", "ml-dsa", "signature", "safe", False, ("sign", "verify")),
    _a("slh-dsa", "SLH-DSA", "slh-dsa", "signature", "safe", False, ("sign", "verify")),
    _a("fn-dsa", "FN-DSA", "fn-dsa", "signature", "safe", False, ("sign", "verify")),
    _a("hash-sig", "XMSS/LMS", "hash-sig", "signature", "safe", False, ("sign", "verify")),
    _a("hybrid-kem", "HYBRID-KEM", "hybrid-kem", "kem", "hybrid", False,
       ("encapsulate", "decapsulate")),
]}

# NIST post-quantum security category per parameter set.
PQ_LEVEL = {
    ("ml-kem", "512"): 1, ("ml-kem", "768"): 3, ("ml-kem", "1024"): 5,
    ("ml-dsa", "44"): 2, ("ml-dsa", "65"): 3, ("ml-dsa", "87"): 5,
}

_CURVES = {
    "p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256", "nistp256": "P-256",
    "256": "P-256", "x962prime256v1": "P-256", "es256": "P-256",
    "p384": "P-384", "secp384r1": "P-384", "nistp384": "P-384", "384": "P-384",
    "es384": "P-384",
    "p521": "P-521", "secp521r1": "P-521", "nistp521": "P-521", "521": "P-521",
    "es512": "P-521",
    "p224": "P-224", "secp224r1": "P-224", "224": "P-224",
    "secp256k1": "secp256k1", "k256": "secp256k1", "es256k": "secp256k1",
    "nist256p": "P-256", "nist384p": "P-384", "nist521p": "P-521",
}
_DILITHIUM = {"2": "44", "3": "65", "5": "87"}


def normalize_curve(text: str) -> Optional[str]:
    return _CURVES.get(re.sub(r"[^a-z0-9]", "", text.lower()))


CURVE_RE = re.compile(
    r"(?<![A-Za-z0-9])(prime256v1|secp(?:224|256|384|521)r1|secp256k1|nistp(?:256|384|521)"
    r"|P-?(?:224|256|384|521))(?![A-Za-z0-9])", re.I)
KEYSIZE_RE = re.compile(
    r"(?<![\w.])(512|768|1024|1536|2048|3072|4096|6144|7680|8192|15360|16384)(?![\w.])")


@dataclass(frozen=True)
class Rule:
    id: str
    algo: str
    confidence: str
    regex: "re.Pattern[str]"
    sized: bool = False     # look for a key size / curve on this and the next few lines
    kind: str = "call"      # call | name | import | config | mention
    param: Optional[str] = None   # fixed parameter when the pattern implies one


# Rules that match a type or class name: a real use only when followed by a call.
_NAME_RULES = {"py-eddsa", "py-x25519", "rust-rsa", "rust-ec-crate", "rust-ed25519",
               "rust-x25519", "dotnet-rsa", "dotnet-ecdsa", "dotnet-ecdh", "dotnet-dsa",
               "ruby-rsa", "ruby-ec", "ruby-dsa", "ruby-dh",
               "swift-ec-sign", "swift-ec-kex", "swift-curve25519-sign",
               "swift-curve25519-kex", "bc-rsa", "bc-ec", "bc-ecdsa", "bc-ecdh", "bc-eddsa",
               "bc-x25519", "py-nacl-sign", "py-nacl-box"}


def _r(rid: str, algo: str, conf: str, pattern: str, sized: bool = False,
       flags: int = 0, param: Optional[str] = None) -> Rule:
    if rid in _NAME_RULES:
        kind = "name"
    elif rid.startswith("go-import-"):
        kind = "import"
    elif conf == LOW:
        kind = "mention"
    else:
        kind = "call" if conf == HIGH else "config"
    return Rule(rid, algo, conf, re.compile(pattern, flags), sized, kind, param)


I = re.I
RULES: List[Rule] = [
    # ---------------- Python ----------------
    _r("py-rsa-keygen", "rsa", HIGH, r"\brsa\.generate_private_key\s*\(", True),
    _r("py-pycryptodome-rsa", "rsa", HIGH,
       r"\bRSA\.(?:generate|import_key|importKey|construct)\s*\(", True),
    _r("py-rsa-sign", "rsa-sign", HIGH, r"\bpadding\.PSS\s*\(|\bpkcs1_15\.new\s*\(|\bpss\.new\s*\("),
    _r("py-rsa-enc", "rsa-enc", HIGH,
       r"\bpadding\.OAEP\s*\(|\bPKCS1_OAEP\.new\s*\(|\bPKCS1_v1_5\.new\s*\("),
    _r("py-ec-keygen", "ec", HIGH,
       r"\bec\.(?:generate_private_key|derive_private_key)\s*\(|\bECC\.generate\s*\(", True),
    _r("py-ec-curve", "ec", HIGH, r"\bec\.(SECP(?:224|256|384|521)[RK]1)\b"),
    _r("py-ecdsa", "ecdsa", HIGH, r"\bec\.ECDSA\s*\("),
    _r("py-ecdh", "ecdh", HIGH, r"\bec\.ECDH\s*\("),
    _r("py-eddsa", "eddsa", HIGH, r"\bEd(?:25519|448)(?:Private|Public)Key\b"),
    _r("py-x25519", "x25519", HIGH, r"\bX(?:25519|448)(?:Private|Public)Key\b"),
    _r("py-dsa", "dsa", HIGH, r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(", True),
    _r("py-dh", "dh", HIGH,
       r"\bdh\.generate_parameters\s*\(|\bdh\.DHParameterNumbers\b", True),
    # ---------------- Go ----------------
    _r("go-rsa-keygen", "rsa", HIGH, r"\brsa\.(?:GenerateKey|GenerateMultiPrimeKey)\s*\(", True),
    _r("go-rsa-sign", "rsa-sign", HIGH,
       r"\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\("),
    _r("go-rsa-enc", "rsa-enc", HIGH,
       r"\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\s*\("),
    _r("go-ecdsa", "ecdsa", HIGH,
       r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\("),
    _r("go-elliptic", "ec", HIGH, r"\belliptic\.P(?:224|256|384|521)\s*\("),
    _r("go-ecdh", "ecdh", HIGH, r"\becdh\.P(?:256|384|521)\s*\("),
    _r("go-x25519", "x25519", HIGH,
       r"\becdh\.X25519\s*\(|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\("),
    _r("go-ed25519", "eddsa", HIGH,
       r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\("),
    _r("go-dsa", "dsa", HIGH, r"\bdsa\.(?:GenerateKey|GenerateParameters|Sign|Verify)\s*\("),
    _r("go-import-rsa", "rsa", MEDIUM, r'"crypto/rsa"'),
    _r("go-import-ecdsa", "ecdsa", MEDIUM, r'"crypto/ecdsa"'),
    _r("go-import-ec", "ec", MEDIUM, r'"crypto/elliptic"'),
    _r("go-import-ecdh", "ecdh", MEDIUM, r'"crypto/ecdh"'),
    _r("go-import-ed25519", "eddsa", MEDIUM, r'"crypto/ed25519"'),
    _r("go-import-dsa", "dsa", MEDIUM, r'"crypto/dsa"'),
    # ---------------- Java / Kotlin (JCA) ----------------
    _r("jca-rsa", "rsa", HIGH,
       r"\b(?:KeyPairGenerator|KeyFactory)\.getInstance\(\s*\"RSA\"", True),
    _r("jca-ec", "ec", HIGH,
       r"\b(?:KeyPairGenerator|KeyFactory)\.getInstance\(\s*\"EC\"", True),
    _r("jca-dsa", "dsa", HIGH,
       r"\b(?:KeyPairGenerator|KeyFactory)\.getInstance\(\s*\"DSA\"", True),
    _r("jca-dh", "dh", HIGH,
       r"\b(?:KeyPairGenerator|KeyFactory|KeyAgreement)\.getInstance\(\s*\"(?:DH|DiffieHellman)\"",
       True),
    _r("jca-eddsa", "eddsa", HIGH,
       r"\b(?:KeyPairGenerator|KeyFactory|Signature)\.getInstance\(\s*\"(?:Ed25519|Ed448|EdDSA)\""),
    _r("jca-xdh", "x25519", HIGH,
       r"\b(?:KeyPairGenerator|KeyFactory|KeyAgreement)\.getInstance\(\s*\"(?:X25519|X448|XDH)\""),
    _r("jca-rsa-cipher", "rsa-enc", HIGH, r"\bCipher\.getInstance\(\s*\"RSA"),
    _r("jca-rsa-sig", "rsa-sign", HIGH,
       r"\bSignature\.getInstance\(\s*\"(?:\w+with)?RSA", flags=I),
    _r("jca-ecdsa-sig", "ecdsa", HIGH, r"\bSignature\.getInstance\(\s*\"\w+withECDSA", flags=I),
    _r("jca-dsa-sig", "dsa", HIGH, r"\bSignature\.getInstance\(\s*\"\w+withDSA", flags=I),
    _r("jca-ecdh", "ecdh", HIGH, r"\bKeyAgreement\.getInstance\(\s*\"ECDH"),
    # ---------------- JavaScript / TypeScript ----------------
    _r("node-rsa-keygen", "rsa", HIGH,
       r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]rsa(?:-pss)?['\"]", True),
    _r("node-ec-keygen", "ec", HIGH, r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]ec['\"]", True),
    _r("node-eddsa-keygen", "eddsa", HIGH,
       r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]ed(?:25519|448)['\"]"),
    _r("node-x25519-keygen", "x25519", HIGH,
       r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]x(?:25519|448)['\"]"),
    _r("node-dsa-keygen", "dsa", HIGH, r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]dsa['\"]", True),
    _r("node-dh-keygen", "dh", HIGH, r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]dh['\"]", True),
    _r("node-ecdh", "ecdh", HIGH, r"\bcreateECDH\s*\("),
    _r("node-dh", "dh", HIGH,
       r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(", True),
    _r("node-rsa-enc", "rsa-enc", HIGH,
       r"\b(?:publicEncrypt|privateDecrypt)\s*\("),
    _r("node-rsa-sign", "rsa-sign", HIGH, r"\bcreate(?:Sign|Verify)\(\s*['\"]RSA-"),
    _r("webcrypto-rsa-sign", "rsa-sign", HIGH, r"['\"](?:RSASSA-PKCS1-v1_5|RSA-PSS)['\"]"),
    _r("webcrypto-rsa-enc", "rsa-enc", HIGH, r"['\"](?:RSA-OAEP(?:-\d+)?|RSA1_5)['\"]"),
    _r("webcrypto-ecdsa", "ecdsa", HIGH, r"\bname['\"]?\s*:\s*['\"]ECDSA['\"]"),
    _r("webcrypto-ecdh", "ecdh", HIGH, r"\bname['\"]?\s*:\s*['\"]ECDH['\"]"),
    # ---------------- C / C++ (OpenSSL) ----------------
    _r("openssl-rsa", "rsa", HIGH,
       r"\bRSA_(?:generate_key(?:_ex)?|new|public_encrypt|private_decrypt|sign|verify)\s*\("
       r"|\bEVP_PKEY_RSA(?:_PSS)?\b|\bEVP_RSA_gen\s*\(", True),
    _r("openssl-ec", "ec", HIGH,
       r"\bEC_KEY_(?:new_by_curve_name|generate_key)\s*\(|\bEVP_PKEY_EC\b|\bEVP_EC_gen\s*\("),
    _r("openssl-ec-nid", "ec", HIGH,
       r"\bNID_(X9_62_prime256v1|secp224r1|secp384r1|secp521r1|secp256k1)\b"),
    _r("openssl-ecdsa", "ecdsa", HIGH, r"\bECDSA_(?:do_)?(?:sign|verify)\w*\s*\("),
    _r("openssl-ecdh", "ecdh", HIGH, r"\bECDH_compute_key\s*\("),
    _r("openssl-dh", "dh", HIGH,
       r"\bDH_(?:generate_key|generate_parameters(?:_ex)?|compute_key|new)\s*\(|\bEVP_PKEY_DH\b",
       True),
    _r("openssl-dsa", "dsa", HIGH,
       r"\bDSA_(?:generate_key|generate_parameters(?:_ex)?|sign|verify|new)\s*\(|\bEVP_PKEY_DSA\b",
       True),
    _r("openssl-eddsa", "eddsa", HIGH, r"\bEVP_PKEY_ED(?:25519|448)\b"),
    _r("openssl-x25519", "x25519", HIGH, r"\bEVP_PKEY_X(?:25519|448)\b"),
    # ---------------- Rust ----------------
    _r("rust-rsa", "rsa", HIGH, r"\bRsa(?:Private|Public)Key\b|\buse\s+rsa::", True),
    _r("rust-ec-crate", "ec", HIGH, r"\b([pk]256|p384|p521)::"),
    _r("rust-ed25519", "eddsa", HIGH, r"\bed25519_dalek\b|\bEd25519KeyPair\b"),
    _r("rust-x25519", "x25519", HIGH, r"\bx25519_dalek\b"),
    _r("rust-ring-ecdsa", "ecdsa", HIGH, r"\bECDSA_P(?:256|384)_SHA\d+\w*"),
    _r("rust-ring-rsa", "rsa-sign", HIGH, r"\bRSA_(?:PKCS1|PSS)_(?:\d+_\d+_)?SHA\d+\w*"),
    # ---------------- C# ----------------
    _r("dotnet-rsa", "rsa", HIGH,
       r"\bRSA\.Create\s*\(|\bRSACryptoServiceProvider\b|\bRSACng\b", True),
    _r("dotnet-ecdsa", "ecdsa", HIGH, r"\bECDsa\.Create\s*\(|\bECDsaCng\b"),
    _r("dotnet-ecdh", "ecdh", HIGH, r"\bECDiffieHellman(?:Cng)?\b"),
    _r("dotnet-dsa", "dsa", HIGH, r"\bDSACryptoServiceProvider\b|\bDSA\.Create\s*\("),
    # ---------------- Ruby / PHP ----------------
    _r("ruby-rsa", "rsa", HIGH, r"\bOpenSSL::PKey::RSA\b", True),
    _r("ruby-ec", "ec", HIGH, r"\bOpenSSL::PKey::EC\b", True),
    _r("ruby-dsa", "dsa", HIGH, r"\bOpenSSL::PKey::DSA\b", True),
    _r("ruby-dh", "dh", HIGH, r"\bOpenSSL::PKey::DH\b", True),
    _r("php-rsa", "rsa", HIGH, r"\bOPENSSL_KEYTYPE_RSA\b", True),
    _r("php-ec", "ec", HIGH, r"\bOPENSSL_KEYTYPE_EC\b", True),
    _r("php-dsa", "dsa", HIGH, r"\bOPENSSL_KEYTYPE_DSA\b"),
    _r("php-dh", "dh", HIGH, r"\bOPENSSL_KEYTYPE_DH\b"),
    # ---------------- JOSE / JWT ----------------
    _r("jose-rsa", "rsa-sign", MEDIUM, r"['\"](?:RS|PS)(?:256|384|512)['\"]"),
    _r("jose-ecdsa", "ecdsa", MEDIUM, r"['\"](ES(?:256K|256|384|512))['\"]"),
    _r("jose-eddsa", "eddsa", MEDIUM, r"['\"]EdDSA['\"]"),
    _r("jose-ecdh", "ecdh", MEDIUM, r"['\"]ECDH-ES(?:\+A\d+KW)?['\"]"),
    # ---------------- TLS cipher suites ----------------
    _r("tls-ecdhe", "ecdh", MEDIUM,
       r"\bTLS_ECDHE?_\w*WITH_\w+|\bECDHE-(?:RSA|ECDSA|PSK)-[A-Z0-9-]+"),
    _r("tls-dhe", "dh", MEDIUM, r"\bTLS_DHE?_\w*WITH_\w+|\bDHE-(?:RSA|DSS|PSK)-[A-Z0-9-]+"),
    _r("tls-rsa-kex", "rsa-enc", MEDIUM, r"\bTLS_RSA_WITH_\w+"),
    # ---------------- SSH ----------------
    _r("ssh-rsa", "rsa-sign", MEDIUM, r"(?<![\w-])ssh-rsa\b|(?<![\w-])rsa-sha2-(?:256|512)\b"),
    _r("ssh-ecdsa", "ecdsa", MEDIUM, r"(?<![\w-])ecdsa-sha2-(nistp(?:256|384|521))\b"),
    _r("ssh-ed25519", "eddsa", MEDIUM, r"(?<![\w-])ssh-ed25519\b"),
    _r("ssh-dss", "dsa", MEDIUM, r"(?<![\w-])ssh-dss\b"),
    _r("ssh-kex-dh", "dh", MEDIUM, r"(?<![\w-])diffie-hellman-group[\w-]+"),
    _r("ssh-kex-ecdh", "ecdh", MEDIUM, r"(?<![\w-])ecdh-sha2-(nistp(?:256|384|521))\b"),
    _r("ssh-kex-x25519", "x25519", MEDIUM, r"(?<![\w-])curve25519-sha256\b"),
    # ---------------- Python: PyNaCl, python-ecdsa, paramiko ----------------
    _r("py-nacl-sign", "eddsa", HIGH, r"\bnacl\.signing\.(?:SigningKey|VerifyKey)\b",
       param="Ed25519"),
    _r("py-nacl-box", "x25519", HIGH, r"\bnacl\.public\.(?:PrivateKey|PublicKey|Box|SealedBox)\b",
       param="X25519"),
    _r("py-ecdsa-lib", "ecdsa", HIGH,
       r"\b(?:SigningKey|VerifyingKey)\.(?:generate|from_string|from_pem|from_der)\s*\("
       r"[^)\n]*\bcurve\s*=\s*(?:\w+\.)?(NIST(?:256|384|521)p|SECP256k1)"),
    _r("py-paramiko-rsa", "rsa-sign", HIGH,
       r"\bRSAKey\.(?:generate|from_private_key(?:_file)?)\s*\(|\bRSAKey\s*\(", True),
    _r("py-paramiko-ecdsa", "ecdsa", HIGH,
       r"\bECDSAKey\.(?:generate|from_private_key(?:_file)?)\s*\(|\bECDSAKey\s*\("),
    _r("py-paramiko-ed25519", "eddsa", HIGH,
       r"\bEd25519Key\.(?:from_private_key(?:_file)?)\s*\(|\bEd25519Key\s*\("),
    _r("py-paramiko-dss", "dsa", HIGH,
       r"\bDSSKey\.(?:generate|from_private_key(?:_file)?)\s*\(|\bDSSKey\s*\("),
    # ---------------- JavaScript libraries ----------------
    _r("js-forge-rsa", "rsa", HIGH, r"\bpki\.rsa\.generateKeyPair\s*\(", True),
    _r("js-forge-ed25519", "eddsa", HIGH, r"\bpki\.ed25519\.\w+\s*\("),
    _r("js-elliptic", "ec", HIGH, r"\bnew\s+(?:\w+\.)?[eE][cC]\(\s*['\"](secp256k1|p256|p384|p521)['\"]"),
    _r("js-elliptic-eddsa", "eddsa", HIGH, r"\bnew\s+(?:\w+\.)?EdDSA\(\s*['\"]ed25519['\"]"),
    _r("js-tweetnacl-sign", "eddsa", HIGH,
       r"\bnacl\.sign(?:\.keyPair(?:\.fromSeed|\.fromSecretKey)?|\.detached(?:\.verify)?|\.open)?"
       r"\s*\(", param="Ed25519"),
    _r("js-tweetnacl-box", "x25519", HIGH,
       r"\bnacl\.(?:box(?:\.keyPair|\.before|\.open)?|scalarMult(?:\.base)?)\s*\(",
       param="X25519"),
    _r("js-noble-ec", "ec", HIGH,
       r"\b(secp256k1|p256|p384|p521)\.(?:sign|verify|getPublicKey|getSharedSecret|keygen)\s*\("),
    _r("js-noble-ed25519", "eddsa", HIGH,
       r"\bed25519\.(?:sign|verify|getPublicKey|keygen)\s*\("),
    _r("js-noble-x25519", "x25519", HIGH,
       r"\bx25519\.(?:getSharedSecret|getPublicKey|scalarMult|keygen)\s*\("),
    # ---------------- Swift / Apple ----------------
    _r("swift-ec-sign", "ecdsa", HIGH, r"\b(P256|P384|P521)\.Signing\b"),
    _r("swift-ec-kex", "ecdh", HIGH, r"\b(P256|P384|P521)\.KeyAgreement\b"),
    _r("swift-curve25519-sign", "eddsa", HIGH, r"\bCurve25519\.Signing\b"),
    _r("swift-curve25519-kex", "x25519", HIGH, r"\bCurve25519\.KeyAgreement\b"),
    _r("apple-seckey-rsa", "rsa", HIGH, r"\bkSecAttrKeyTypeRSA\b", True),
    _r("apple-seckey-ec", "ec", HIGH, r"\bkSecAttrKeyTypeEC(?:SECPrimeRandom)?\b"),
    # ---------------- Bouncy Castle (Java, C#) ----------------
    _r("bc-rsa", "rsa", HIGH,
       r"\bRSAKeyPairGenerator\b|\bRSAKeyGenerationParameters\b|\bRSA(?:Blinded)?Engine\b", True),
    _r("bc-ec", "ec", HIGH, r"\bECKeyPairGenerator\b|\bECKeyGenerationParameters\b"),
    _r("bc-ecdsa", "ecdsa", HIGH, r"\bECDSASigner\b"),
    _r("bc-ecdh", "ecdh", HIGH, r"\bECDHC?BasicAgreement\b"),
    _r("bc-eddsa", "eddsa", HIGH,
       r"\bEd(?:25519|448)(?:Signer|KeyPairGenerator|PrivateKeyParameters|PublicKeyParameters)\b"),
    _r("bc-x25519", "x25519", HIGH,
       r"\bX(?:25519|448)(?:Agreement|KeyPairGenerator|PrivateKeyParameters|PublicKeyParameters)\b"),
    # ---------------- Command lines (shell scripts, Dockerfiles, CI files) ----------------
    _r("cli-openssl-genrsa", "rsa", HIGH, r"\bopenssl\s+genrsa\b", True),
    _r("cli-openssl-newkey-rsa", "rsa", HIGH, r"-newkey\s+rsa:(\d+)"),
    _r("cli-openssl-newkey-ec", "ec", HIGH, r"-newkey\s+ec\b", True),
    _r("cli-openssl-algorithm-rsa", "rsa", HIGH, r"-algorithm\s+RSA(?:-PSS)?\b", True, flags=I),
    _r("cli-openssl-algorithm-ec", "ec", HIGH, r"-algorithm\s+EC\b", True, flags=I),
    _r("cli-openssl-algorithm-eddsa", "eddsa", HIGH, r"-algorithm\s+ED(?:25519|448)\b", flags=I),
    _r("cli-openssl-algorithm-xdh", "x25519", HIGH, r"-algorithm\s+X(?:25519|448)\b", flags=I),
    _r("cli-openssl-ecparam", "ec", HIGH, r"\bopenssl\s+ecparam\b", True),
    _r("cli-openssl-dhparam", "dh", HIGH, r"\bopenssl\s+dhparam\b", True),
    _r("cli-openssl-dsa", "dsa", HIGH, r"\bopenssl\s+(?:dsaparam|gendsa)\b", True),
    _r("cli-ssh-keygen-rsa", "rsa-sign", HIGH, r"\bssh-keygen\b[^\n|;&]*?-t\s*rsa\b", True),
    _r("cli-ssh-keygen-ecdsa", "ecdsa", HIGH, r"\bssh-keygen\b[^\n|;&]*?-t\s*ecdsa\b"),
    _r("cli-ssh-keygen-ed25519", "eddsa", HIGH, r"\bssh-keygen\b[^\n|;&]*?-t\s*ed25519\b"),
    _r("cli-ssh-keygen-dsa", "dsa", HIGH, r"\bssh-keygen\b[^\n|;&]*?-t\s*dsa\b"),
    # ---------------- Infrastructure as code and key settings ----------------
    _r("cfg-key-rsa", "rsa", MEDIUM,
       r"\b(?:algorithm|key_?algorithm|key_?type)[\"']?\s*[:=]\s*[\"']?RSA\b", True, flags=I),
    _r("cfg-key-ecdsa", "ecdsa", MEDIUM,
       r"\b(?:algorithm|key_?algorithm|key_?type)[\"']?\s*[:=]\s*[\"']?ECDSA\b", True, flags=I),
    _r("cfg-key-ec", "ec", MEDIUM,
       r"\b(?:algorithm|key_?algorithm|key_?type)[\"']?\s*[:=]\s*[\"']?EC\b", True, flags=I),
    _r("cfg-key-eddsa", "eddsa", MEDIUM,
       r"\b(?:algorithm|key_?algorithm|key_?type)[\"']?\s*[:=]\s*[\"']?Ed(?:25519|448|DSA)\b",
       flags=I),
    _r("kms-rsa", "rsa", MEDIUM, r"\bRSA_(2048|3072|4096)\b"),
    _r("kms-ecc", "ec", MEDIUM, r"\bECC_NIST_P(256|384|521)\b"),
    _r("kms-ecc-k1", "ec", MEDIUM, r"\bECC_SECG_P256K1\b", param="secp256k1"),
    # ---------------- Named curves anywhere ----------------
    _r("curve-name", "ec", MEDIUM,
       r"(?<![A-Za-z0-9])(prime256v1|secp(?:224|256|384|521)r1|secp256k1"
       r"|P-(?:224|256|384|521))(?![A-Za-z0-9])"),
    # ---------------- Post-quantum and hybrid ----------------
    _r("pq-hybrid-kem", "hybrid-kem", MEDIUM,
       r"(?<![A-Za-z0-9])(sntrup761x25519-sha512|mlkem768x25519-sha256|X25519MLKEM768"
       r"|X25519Kyber768\w*|SecP256r1MLKEM768|SecP384r1MLKEM1024)", flags=I),
    _r("pq-ml-kem", "ml-kem", MEDIUM,
       r"(?<![A-Za-z0-9])(?:ML[-_]?KEM|(?:CRYSTALS[-_])?Kyber)[-_]?(512|768|1024)?(?![A-Za-z0-9])",
       flags=I),
    _r("pq-ml-dsa", "ml-dsa", MEDIUM,
       r"(?<![A-Za-z0-9])(?:ML[-_]?DSA|(?:CRYSTALS[-_])?Dilithium)[-_]?(44|65|87|2|3|5)?"
       r"(?![A-Za-z0-9])", flags=I),
    _r("pq-slh-dsa", "slh-dsa", MEDIUM,
       r"(?<![A-Za-z0-9])(?:SLH[-_]?DSA|SPHINCS\+?)", flags=I),
    _r("pq-fn-dsa", "fn-dsa", MEDIUM,
       r"(?<![A-Za-z0-9])(?:FN[-_]?DSA|Falcon[-_]?(?:512|1024))(?![A-Za-z0-9])", flags=I),
    _r("pq-hash-sig", "hash-sig", MEDIUM, r"\bXMSS(?:MT)?\b|\bHSS/LMS\b|\bLMS_SHA256\w*"),
    # ---------------- Bare mentions (off by default) ----------------
    _r("mention-rsa", "rsa", LOW, r"\bRSA\b"),
    _r("mention-ecdsa", "ecdsa", LOW, r"\bECDSA\b"),
    _r("mention-ecdh", "ecdh", LOW, r"\bECDHE?\b"),
    _r("mention-eddsa", "eddsa", LOW, r"\bEd25519\b", flags=I),
    _r("mention-x25519", "x25519", LOW, r"\bX25519\b", flags=I),
    _r("mention-dh", "dh", LOW, r"\bDiffie[- ]?Hellman\b", flags=I),
]

# Cheap whole-file test so most files never reach the per-line rules.
PREFILTER = re.compile(
    r"rsa|ec\.|ecd|ecc|elliptic|dsa|25519|448|diffie|dh[._(:\"']|_DH|DHE|::DH|KEYTYPE|"
    r"getInstance|generateKeyPair|[\"'][EPR]S\d{3}|secp|prime256|nistp|P-\d{3}|[pk]256::|"
    r"p384::|p521::|kem|kyber|dilithium|sphincs|falcon|xmss|lms|sntrup|padding\.|pkcs1|"
    r"oaep|pss\.|publicEncrypt|privateDecrypt|BEGIN |nacl|openssl|keygen|algorithm|key_?type|"
    r"kSecAttr|ECKeyPair|\bEC\(|p(?:256|384|521)\.|SigningKey|VerifyingKey", re.I)


def param_for(rule: Rule, match: "re.Match[str]") -> Optional[str]:
    """Parameter (curve or parameter set) carried by the match itself, if any."""
    group = match.group(1) if match.re.groups else None
    if not group:
        return rule.param
    family = ALGORITHMS[rule.algo].family
    if family == "ec":
        return normalize_curve(group)
    if rule.algo == "ml-dsa":
        return _DILITHIUM.get(group, group)
    if rule.algo == "hybrid-kem":
        return group
    return group
