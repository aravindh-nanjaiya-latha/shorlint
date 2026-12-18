# shorlint:ignore-file  (fixtures below are deliberate examples)
import base64
import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from shorlint import keys, report
from shorlint.cli import main
from shorlint.rules import PREFILTER
from shorlint.scanner import scan, scan_paths, scan_text

CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")
EXPECT = re.compile(r"\s*(?:#|//)\s*expect:\s*(.*)$")

RSA_CERT = """-----BEGIN CERTIFICATE-----
MIICmjCCAYICCQCDbIy0k7uy6zANBgkqhkiG9w0BAQsFADAPMQ0wCwYDVQQDDAR0
ZXN0MB4XDTI2MTIxMzIyMzkzNloXDTM2MTIxMDIyMzkzNlowDzENMAsGA1UEAwwE
dGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMMHInpG10d491fP
9o37u/hAK/e+psQTUSHzNP3WVN9OLtcelfV5wjg+kCfsYRKB2aO8wcEBhqOnVHiD
u6F25nTi0/h2Dy3QrsLk2qVrcC2BRbhzVkx4qel6912WF6Mobdi8sQ1cvXHYxZXm
FX1AY4K92ZDINLiADbirjQ/cjj0IOUZQ6CaOGeK11V68d+J3WW/ABJFa4UsUMGC8
qTTG/uX3PpW5outhbnQVC1nRP0SbRrBchoW/TXJizcNi3Nq15kmAQITLT4ZgcVKu
cha77rtQICn+R2EDP4nvhJWRRFHbuzBj9BJ5vyoAs8NRrM2aYr+NvB79WwWYDFD3
wh670QMCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAu6EnxXDV7rjPYsJD7OY4gFpv
0Z8wpYUj5yRdAl0kP6bk15f1ze6ff84xAfa3G1rN1zv7ytDi1TKi2Fu5129oaK3O
k0Ibrj2YXYbBrdk08HBfWpOobTCxOboY48mxZLhNnTrqXCR3eRdSOfKrhJDkuQ9T
YjjaHJfJ87v+MJdFtplB3eG3BknbZRlPFHfBQNh88pCk0U31R5TsO4tA0/7epYgW
8d1rZbkH4rJeetx0c+1uueM7pzCmkROmVD1LtUBI/+z7ZTPcmGtIxCDozaOZMgSE
KgxIZ+kamhdTFZVqTzanlyrypOY/1gXtIDU1oZ1JMunyFH/Td5ITz3OJ0rQcMQ==
-----END CERTIFICATE-----
"""
EC_CERT = """-----BEGIN CERTIFICATE-----
MIIBDTCBtAIJAJVf3yPWOtLFMAoGCCqGSM49BAMCMA8xDTALBgNVBAMMBHRlc3Qw
HhcNMjYxMjEzMjIzOTM2WhcNMzYxMjEwMjIzOTM2WjAPMQ0wCwYDVQQDDAR0ZXN0
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECt5X4xjiqTB1Qsb4S6Ihbb0qEsQR
rrqo3o+nRytYOvqTlQQIYZ6vFiOTXorGIczmCwAUYb5OY+8Q+qrq4R650TAKBggq
hkjOPQQDAgNIADBFAiB02gkneMZRCNZRH4o4KSFd/SH80JDBwAZ4fTM/BEE0LwIh
AIf01ouMI22eSlW1nL7YCfO9ghiKdFwybmXDMfXcV6Tq
-----END CERTIFICATE-----
"""
RSA_PKCS1_PUB = """-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAwwciekbXR3j3V8/2jfu7+EAr976mxBNRIfM0/dZU304u1x6V9XnC
OD6QJ+xhEoHZo7zBwQGGo6dUeIO7oXbmdOLT+HYPLdCuwuTapWtwLYFFuHNWTHip
6Xr3XZYXoyht2LyxDVy9cdjFleYVfUBjgr3ZkMg0uIANuKuND9yOPQg5RlDoJo4Z
4rXVXrx34ndZb8AEkVrhSxQwYLypNMb+5fc+lbmi62FudBULWdE/RJtGsFyGhb9N
cmLNw2Lc2rXmSYBAhMtPhmBxUq5yFrvuu1AgKf5HYQM/ie+ElZFEUdu7MGP0Enm/
KgCzw1GszZpiv428Hv1bBZgMUPfCHrvRAwIDAQAB
-----END RSA PUBLIC KEY-----
"""
SSH_RSA = ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC2MuQcLsKRlFPpuUQ4F7LswDfVechA5UJx4ZIxMwJDKpku"
           "2ryvFOStD7v734qybFstPWqYk/zBbnmXofcaeTKYE5TQxu8F0CZolGUnYmJ6xYVJZLQ6L5MGAjzlC2xQf2Xj"
           "fhDm5xEZRWYnkHng2Fffj6Vp3+/UbbsoT3HuF7iPSRMlDmbdcUmhU90yVLo2k9BJWkDks2eRsmwBvzXili5Y"
           "thQpGyOwsVFfieuSOnP0kOFLw+k1Cs2VyXspKVzHBWoUGGOkemSz/Gl10rYwKG9zYGvjYs/xtcfNWBInH89j"
           "nVA8u0F6A2lghHDU84328na0+tXRinDa2sd82Vf4XtAQq7Xh0HPg1dYyfZ7r9y8TfIFgABjXOHMOqUshLCk3"
           "/eG48XG39/VLk3SOyW5d0zpFoe3gA8MyCylsSfbHaUW2oeyhpsWtbIfsKAIOJx3ebEBkGhVKeUkf5LMW/Wt0"
           "MgJ62RsBcVKwx55ipq29kK8MgQ9x8whs8jceU+gJ3g8BhAs= test")
SSH_ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMg8e2rQXpzp1TDcEbTJIbpb5sDUQgAxWvkRsK+95mqk test"
SSH_EC = ("ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBKG22nrr++nz"
          "UgS/6KVZpvtZKa8SOIJ/iPEha1Jjs/63Ea76tNDXoR+5l+HmCqTrXWlVpBmQsWejU0qM21C2PGaLhV4ruCSl"
          "RJiYGz2cozwYn7u5A9acVY1crtNykaOHNA== test")


def labels(text, **kw):
    return sorted(f.label for f in scan_text(text, **kw))


class RuleTests(unittest.TestCase):
    CASES = [
        # Python
        ("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", ["RSA-2048"]),
        ("key = RSA.generate(4096)", ["RSA-4096"]),
        ("sig = key.sign(msg, padding.PSS(mgf=padding.MGF1(h), salt_length=32), h)",
         ["RSA-SIG"]),
        ("ct = pub.encrypt(msg, padding.OAEP(mgf=m, algorithm=h, label=None))", ["RSA-ENC"]),
        ("k = ec.generate_private_key(ec.SECP384R1())", ["EC-P-384"]),
        ("sig = k.sign(data, ec.ECDSA(hashes.SHA256()))", ["ECDSA"]),
        ("shared = k.exchange(ec.ECDH(), peer)", ["ECDH"]),
        ("k = Ed25519PrivateKey.generate()", ["Ed25519"]),
        ("k = X25519PrivateKey.generate()", ["X25519"]),
        # Go
        ("key, err := rsa.GenerateKey(rand.Reader, 3072)", ["RSA-3072"]),
        ("priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", ["ECDSA-P-256"]),
        ('\t"crypto/rsa"', ["RSA"]),
        ("pub, priv, _ := ed25519.GenerateKey(nil)", ["Ed25519"]),
        ("k, _ := ecdh.X25519().GenerateKey(rand.Reader)", ["X25519"]),
        # Java
        ('KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(2048);',
         ["RSA-2048"]),
        ('Signature s = Signature.getInstance("SHA256withECDSA");', ["ECDSA"]),
        ('Signature s = Signature.getInstance("SHA256withRSA");', ["RSA-SIG"]),
        ('Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");', ["RSA-ENC"]),
        ('KeyAgreement ka = KeyAgreement.getInstance("ECDH");', ["ECDH"]),
        # JavaScript
        ("const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", ["RSA-2048"]),
        ("const e = crypto.createECDH('secp256k1')", ["ECDH-secp256k1"]),
        ("await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])",
         ["ECDSA-P-256"]),
        ("jwt.sign(payload, key, { algorithm: 'RS256' })", ["RSA-SIG"]),
        ("jwt.sign(payload, key, { algorithm: 'ES384' })", ["ECDSA-P-384"]),
        # C / OpenSSL
        ("EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", ["EC-P-256"]),
        ("RSA_generate_key_ex(rsa, 2048, e, NULL);", ["RSA-2048"]),
        ("ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);", ["Ed25519"]),
        # Rust, C#, Ruby
        ("let key = RsaPrivateKey::new(&mut rng, 2048)?;", ["RSA-2048"]),
        ("use p256::ecdsa::SigningKey;", ["EC-P-256"]),
        ("using var rsa = RSA.Create(4096);", ["RSA-4096"]),
        ("key = OpenSSL::PKey::RSA.new(2048)", ["RSA-2048"]),
        # Config
        ("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", ["ECDH"]),
        ('suites := []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}', ["RSA-ENC"]),
        ("KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256", ["DH", "X25519"]),
        ("HostKeyAlgorithms rsa-sha2-512", ["RSA-SIG"]),
        # Post-quantum
        ("KexAlgorithms mlkem768x25519-sha256", ["mlkem768x25519-sha256"]),
        ("ssl_ecdh_curve X25519MLKEM768;", ["X25519MLKEM768"]),
        ("dk, _ := mlkem.GenerateKey768()", ["ML-KEM"]),
        ('kem = oqs.KeyEncapsulation("ML-KEM-768")', ["ML-KEM-768"]),
        ('sig = oqs.Signature("Dilithium3")', ["ML-DSA-65"]),
    ]

    def test_detects(self):
        for text, expected in self.CASES:
            with self.subTest(text=text):
                self.assertEqual(labels(text), sorted(expected))

    def test_ignores_non_crypto(self):
        for text in [
            "timeout = 2048  # bytes",
            "from falcon import App",
            "the version is 1.2.3 and nothing here",
            "transfer = records[256]",
            "class Parser(object): pass",
            "import dsa_utils_for_graphs",
        ]:
            with self.subTest(text=text):
                self.assertEqual(labels(text), [])

    def test_key_size_found_on_following_lines(self):
        text = "generateKeyPairSync('rsa', {\n  publicExponent: 0x10001,\n  modulusLength: 4096,\n})"
        self.assertEqual(labels(text), ["RSA-4096"])

    def test_hash_size_is_not_a_key_size(self):
        self.assertEqual(labels("PubkeyAcceptedAlgorithms rsa-sha2-512,rsa-sha2-256"),
                         ["RSA-SIG"])

    def test_bare_mentions_need_low_confidence(self):
        text = 'log("we should move away from RSA eventually")'
        self.assertEqual(labels(text), [])
        self.assertEqual(labels(text, min_confidence="low"), ["RSA"])

    def test_every_algorithm_on_a_line_is_reported(self):
        self.assertEqual(labels("const EC_ALGS = ['ES256', 'ES384', 'ES512'];"),
                         ["ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521"])
        self.assertEqual(labels("Ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA"),
                         ["DH", "ECDH"])

    def test_comment_lines_are_skipped_unless_asked(self):
        for text in ["# k = RSA.generate(2048)", "  // rsa.GenerateKey(rand.Reader, 2048)",
                     " * uses RSA.generate(2048) internally", "<!-- RSA.generate(2048) -->"]:
            with self.subTest(text=text):
                self.assertEqual(labels(text), [])
                self.assertEqual(labels(text, include_comments=True), ["RSA-2048"])
        # preprocessor lines and Rust attributes are code, not comments
        self.assertEqual(labels("#define KEY_TYPE EVP_PKEY_RSA"), ["RSA"])
        self.assertEqual(labels("k = RSA.generate(2048)  # legacy"), ["RSA-2048"])
        # a commented-out key is still key material
        self.assertEqual(labels("# " + SSH_ED), ["Ed25519"])

    def test_ignore_markers(self):
        self.assertEqual(labels("k = RSA.generate(2048)  # shorlint:ignore"), [])
        self.assertEqual(labels("# shorlint:ignore-file\nk = RSA.generate(2048)"), [])

    def test_line_and_column(self):
        f = scan_text("x = 1\n  k = RSA.generate(2048)")[0]
        self.assertEqual((f.line, f.column), (2, 7))


class CorpusTests(unittest.TestCase):
    """Labelled files: a trailing `expect: LABEL/kind` comment marks every line that must be
    reported, and every other line must stay silent."""

    def load(self, name):
        expected, lines = {}, []
        with open(os.path.join(CORPUS, name), encoding="utf-8") as fh:
            for number, line in enumerate(fh.read().splitlines(), 1):
                m = EXPECT.search(line)
                if m:
                    expected[number] = sorted(x.strip() for x in m.group(1).split(","))
                    line = line[:m.start()]
                lines.append(line)
        return expected, lines

    def test_corpus(self):
        names = sorted(os.listdir(CORPUS))
        self.assertGreaterEqual(len(names), 9)
        total = 0
        for name in names:
            expected, lines = self.load(name)
            got = {}
            for f in scan_text("\n".join(lines), "src/" + name):
                got.setdefault(f.line, []).append("%s/%s" % (f.label, f.kind))
            got = {k: sorted(v) for k, v in got.items()}
            for number in sorted(set(expected) | set(got)):
                with self.subTest(file=name, line=number, text=lines[number - 1].strip()):
                    self.assertEqual(got.get(number, []), expected.get(number, []))
            total += len(expected)
        self.assertGreaterEqual(total, 45)

    def test_prefilter_lets_every_expected_line_through(self):
        for name in sorted(os.listdir(CORPUS)):
            expected, lines = self.load(name)
            for number in expected:
                with self.subTest(file=name, line=number):
                    self.assertTrue(PREFILTER.search(lines[number - 1]))
        for text, _ in RuleTests.CASES:
            with self.subTest(text=text):
                self.assertTrue(PREFILTER.search(text))


class KindTests(unittest.TestCase):
    def kinds(self, text, path="src/a.py"):
        return [(f.line, f.label, f.kind) for f in scan_text(text, path)]

    def test_calls_versus_references(self):
        text = (
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
            "def seal(key: Ed25519PrivateKey, data: bytes) -> bytes:\n"
            "    assert isinstance(key, Ed25519PrivateKey)\n"
            "    return key.sign(data)\n"
            "k = Ed25519PrivateKey.generate()\n"
            "k2 = Ed25519PrivateKey.from_private_bytes(seed)\n")
        self.assertEqual(self.kinds(text), [
            (1, "Ed25519", "reference"), (2, "Ed25519", "reference"),
            (3, "Ed25519", "reference"), (4, "Ed25519", "use"),
            (5, "Ed25519", "use"), (6, "Ed25519", "use")])

    def test_multi_line_import_is_a_reference(self):
        text = "from x.ed25519 import (\n    Ed25519PrivateKey,\n    Ed25519PublicKey,\n)\n"
        self.assertEqual([k for _, _, k in self.kinds(text)], ["reference", "reference"])

    def test_other_languages(self):
        self.assertEqual(self.kinds('import (\n\t"crypto/rsa"\n)', "a.go"),
                         [(2, "RSA", "reference")])
        self.assertEqual(self.kinds("use p256::ecdsa::SigningKey;", "a.rs"),
                         [(1, "EC-P-256", "reference")])
        self.assertEqual(self.kinds("let k = p256::ecdsa::SigningKey::random(&mut rng);", "a.rs"),
                         [(1, "EC-P-256", "use")])
        self.assertEqual(self.kinds("fn f(k: &RsaPrivateKey) {}", "a.rs"),
                         [(1, "RSA", "reference")])
        self.assertEqual(self.kinds("var rsa = new RSACryptoServiceProvider(2048);", "a.cs"),
                         [(1, "RSA-2048", "use")])
        self.assertEqual(self.kinds("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", "nginx.conf"),
                         [(1, "ECDH", "config")])
        self.assertEqual(self.kinds(SSH_ED, "authorized_keys"), [(1, "Ed25519", "key")])

    def test_key_method_inference(self):
        head = "from x import Ed25519PublicKey\n"
        self.assertEqual(self.kinds(head + "public_key.verify(sig, msg)")[1],
                         (2, "Ed25519", "use"))
        # receiver does not look like a key, so nothing is inferred
        self.assertEqual(len(self.kinds(head + "jwt.verify(token)\nself.verify(x)")), 1)
        # no key type in the file, so nothing to attribute the call to
        self.assertEqual(self.kinds("public_key.verify(sig, msg)"), [])
        # two signature families in one file is ambiguous
        both = head + "k = rsa.generate_private_key(65537, 2048)\nkey.sign(m)"
        self.assertEqual([lab for _, lab, _ in self.kinds(both)], ["Ed25519", "RSA-2048"])
        ecdh = "k = ec.generate_private_key(ec.SECP256R1())\nshared = peer_key.exchange(x)"
        self.assertEqual(self.kinds(ecdh)[1], (2, "ECDH-P-256", "use"))
        rsa = "k = rsa.generate_private_key(65537, key_size=3072)\nct = pub_key.encrypt(m, p)"
        self.assertEqual(self.kinds(rsa)[1], (2, "RSA-ENC-3072", "use"))

    def test_python_docstrings_are_skipped(self):
        text = ('def f():\n    """Make a key.\n\n    Calls RSA.generate(2048) inside.\n    """\n'
                '    return RSA.generate(4096)\n')
        self.assertEqual(self.kinds(text), [(6, "RSA-4096", "use")])
        pem = 'KEY = """\n-----BEGIN EC PRIVATE KEY-----\n"""\n'
        self.assertEqual(self.kinds(pem), [(2, "EC", "key")])

    def test_test_paths(self):
        from shorlint.scanner import is_test_path
        for path in ["tests/a.py", "pkg/test_x.py", "pkg/x_test.go", "web/a.spec.ts",
                     "src/FooTest.java", "a/__tests__/b.js", "conftest.py"]:
            self.assertTrue(is_test_path(path), path)
        for path in ["src/a.py", "src/latest.py", "contest/a.go", "src/attest.rs"]:
            self.assertFalse(is_test_path(path), path)


class KeyMaterialTests(unittest.TestCase):
    def test_rsa_certificate_size(self):
        self.assertEqual(labels(RSA_CERT), ["RSA-2048"])

    def test_ec_certificate_curve(self):
        self.assertEqual(labels(EC_CERT), ["EC-P-256"])

    def test_pkcs1_public_key(self):
        self.assertEqual(labels(RSA_PKCS1_PUB), ["RSA-2048"])

    def test_typed_header_without_body(self):
        self.assertEqual(labels('key = "-----BEGIN RSA PRIVATE KEY-----\\nMIIE..."'), ["RSA"])
        self.assertEqual(labels("-----BEGIN EC PRIVATE KEY-----"), ["EC"])

    def test_ed25519_spki(self):
        der = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
        pem = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % (
            base64.b64encode(der).decode())
        self.assertEqual(labels(pem), ["Ed25519"])

    def test_ml_dsa_spki_is_post_quantum(self):
        der = bytes.fromhex("30820012300b0609608648016503040312") + bytes(8)
        self.assertEqual(keys.classify_der(der), ("ml-dsa", "65"))

    def test_ssh_public_keys(self):
        self.assertEqual(labels(SSH_RSA), ["RSA-SIG-3072"])
        self.assertEqual(labels(SSH_ED), ["Ed25519"])
        self.assertEqual(labels(SSH_EC), ["ECDSA-P-384"])

    def test_garbage_pem_does_not_crash(self):
        self.assertEqual(labels("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----"),
                         [])
        self.assertEqual(labels("-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----"), [])
        self.assertIsNone(keys.rsa_bits(bytes.fromhex("06092a864886f70d0101010500038f")))


class TreeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.write("src/app.py", "k = rsa.generate_private_key(65537, key_size=2048)\n"
                                 "s = k.sign(m, ec.ECDSA(h))\n")
        self.write("src/kex.go", "k, _ := ecdh.P256().GenerateKey(rand.Reader)\n")
        self.write("src/pq.go", "dk, _ := mlkem.GenerateKey768()\n")
        self.write("node_modules/lib/index.js", "crypto.createECDH('secp256k1')\n")
        self.write("vendor/dep/dep.go", "rsa.GenerateKey(rand.Reader, 1024)\n")
        self.write("README.md", "Call `RSA.generate(2048)` to make a key.\n")
        self.write("docs/host.txt", SSH_ED + "\n")
        self.write("certs/server.pem", RSA_CERT)
        with open(os.path.join(self.root, "logo.png"), "wb") as fh:
            fh.write(b"\x89PNG\0\0RSA.generate(2048)")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        full = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(text)

    def found(self, **kw):
        return sorted((f.path, f.label) for f in scan(self.root, **kw).findings)

    def test_default_scan(self):
        self.assertEqual(self.found(), [
            ("certs/server.pem", "RSA-2048"),
            ("docs/host.txt", "Ed25519"),
            ("src/app.py", "ECDSA"),
            ("src/app.py", "RSA-2048"),
            ("src/kex.go", "ECDH-P-256"),
            ("src/pq.go", "ML-KEM"),
        ])

    def test_options(self):
        self.assertIn(("vendor/dep/dep.go", "RSA-1024"), self.found(include_vendored=True))
        self.assertIn(("README.md", "RSA-2048"), self.found(include_docs=True))
        self.assertNotIn(("src/kex.go", "ECDH-P-256"), self.found(excludes=["src/*.go"]))
        self.assertEqual([p for p, _ in self.found(excludes=["src", "certs", "docs"])], [])

    def test_single_file(self):
        result = scan(os.path.join(self.root, "src", "kex.go"))
        self.assertEqual([f.label for f in result.findings], ["ECDH-P-256"])

    def test_cbom(self):
        bom = json.loads(report.to_cbom(scan(self.root)))
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        by_name = {c["name"]: c for c in bom["components"]}
        self.assertEqual(sorted(by_name),
                         ["ECDH-P-256", "ECDSA", "Ed25519", "ML-KEM", "RSA-2048"])
        rsa = by_name["RSA-2048"]
        self.assertEqual(rsa["type"], "cryptographic-asset")
        props = rsa["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(props["parameterSetIdentifier"], "2048")
        self.assertEqual(props["nistQuantumSecurityLevel"], 0)
        self.assertEqual(len(rsa["evidence"]["occurrences"]), 2)
        self.assertEqual(by_name["ECDH-P-256"]["cryptoProperties"]["algorithmProperties"]["curve"],
                         "P-256")
        self.assertNotIn("nistQuantumSecurityLevel",
                         by_name["ML-KEM"]["cryptoProperties"]["algorithmProperties"])
        refs = [c["bom-ref"] for c in bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(sorted(bom["dependencies"][0]["dependsOn"]), sorted(refs))

    def test_sarif_only_lists_vulnerable(self):
        sarif = json.loads(report.to_sarif(scan(self.root)))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 5)
        levels = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r["level"]
                  for r in results}
        self.assertEqual(levels["src/kex.go"], "warning")
        self.assertEqual(levels["docs/host.txt"], "note")
        ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertTrue({r["ruleId"] for r in results} <= ids)

    def test_summary_and_text(self):
        result = scan(self.root)
        s = report.summary(result)
        self.assertEqual((s["vulnerable"], s["hndl"], s["signature"], s["post_quantum"]),
                         (5, 3, 2, 1))
        text = report.to_text(result)
        self.assertIn("QUANTUM-VULNERABLE: 5 hits in 4 files", text)
        self.assertIn("Where: 5 in production code, 0 in tests", text)
        self.assertIn("src/kex.go:1  ECDH-P-256", text)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_cli(self):
        self.assertEqual(self.run_cli("scan", self.root)[0], 0)
        self.assertEqual(self.run_cli("scan", self.root, "--fail-on", "vulnerable")[0], 1)
        self.assertEqual(self.run_cli("scan", self.root, "--fail-on", "hndl",
                                      "--exclude", "src", "--exclude", "certs")[0], 0)
        self.assertEqual(self.run_cli("scan", os.path.join(self.root, "nope"))[0], 2)
        target = os.path.join(self.root, "out.cbom.json")
        code, out, err = self.run_cli("scan", self.root, "-f", "cbom", "-o", target)
        self.assertEqual((code, out), (0, ""))
        self.assertIn("5 quantum-vulnerable", err)
        with open(target) as fh:
            self.assertEqual(json.load(fh)["bomFormat"], "CycloneDX")
        code, out, _ = self.run_cli("scan", self.root, "-f", "json")
        self.assertEqual(json.loads(out)["summary"]["vulnerable"], 5)

    def test_references_do_not_fail_a_run_or_reach_sarif(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "a.py"), "w") as fh:
                fh.write("from x import Ed25519PublicKey\ndef f(k: Ed25519PublicKey): ...\n")
            self.assertEqual(self.run_cli("scan", root, "--fail-on", "vulnerable")[0], 0)
            code, out, _ = self.run_cli("scan", root)
            self.assertIn("a.py  + 2 references to Ed25519", out)
            self.assertNotIn("a.py:1", out)
            self.assertIn("a.py:1", self.run_cli("scan", root, "--all")[1])
            self.assertEqual(json.loads(report.to_sarif(scan(root)))["runs"][0]["results"], [])

    def test_baseline_only_new_findings_fail(self):
        base = os.path.join(self.root, "..", "shorlint-baseline-%d.json" % os.getpid())
        try:
            self.assertEqual(self.run_cli("scan", self.root, "-f", "json", "-o", base)[0], 0)
            args = ("scan", self.root, "--baseline", base, "--fail-on", "vulnerable")
            code, out, _ = self.run_cli(*args)
            self.assertEqual(code, 0)
            self.assertIn("New since baseline: 0", out)
            # moving a known finding down a line does not make it new
            self.write("src/kex.go", "\n\nk, _ := ecdh.P256().GenerateKey(rand.Reader)\n")
            self.assertEqual(self.run_cli(*args)[0], 0)
            self.write("src/new.py", "k = RSA.generate(1024)\n")
            code, out, _ = self.run_cli(*args)
            self.assertEqual(code, 1)
            self.assertIn("New since baseline: 1", out)
            self.assertEqual(self.run_cli("scan", self.root, "--baseline",
                                          os.path.join(self.root, "missing.json"))[0], 2)
        finally:
            if os.path.exists(base):
                os.unlink(base)

    def test_skip_tests(self):
        self.write("tests/test_app.py", "k = RSA.generate(2048)\n")
        self.assertIn(("tests/test_app.py", "RSA-2048"), self.found())
        self.assertNotIn(("tests/test_app.py", "RSA-2048"), self.found(skip_tests=True))
        s = report.summary(scan(self.root))
        self.assertEqual((s["production"], s["test"]), (5, 1))

    @unittest.skipIf(os.name == "nt", "file:// URLs for local clones differ on Windows")
    def test_git_url(self):
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
               "-c", "commit.gpgsign=false"]
        import subprocess
        for cmd in (["init", "-q"], ["add", "src"], ["commit", "-q", "-m", "x"]):
            subprocess.run(git + ["-C", self.root] + cmd, check=True, capture_output=True)
        code, out, _ = self.run_cli("scan", "file://" + os.path.realpath(self.root), "-f", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["root"].startswith("file://"))
        self.assertEqual(sorted({f["path"] for f in data["findings"]}),
                         ["src/app.py", "src/kex.go", "src/pq.go"])
        code, _, err = self.run_cli("scan", "file:///nonexistent/repo.git")
        self.assertEqual(code, 2)
        self.assertIn("git clone failed", err)

    def test_several_paths(self):
        self.write("tests/helper.py", "k = RSA.generate(2048)\n")
        here = os.getcwd()
        os.chdir(self.root)
        try:
            result = scan_paths(["src/app.py", "certs", "tests/helper.py"])
            self.assertEqual(sorted((f.path, f.label, f.scope) for f in result.findings), [
                ("certs/server.pem", "RSA-2048", "prod"),
                ("src/app.py", "ECDSA", "prod"),
                ("src/app.py", "RSA-2048", "prod"),
                ("tests/helper.py", "RSA-2048", "test")])
            self.assertEqual(result.files_scanned, 3)
            kept = scan_paths(["src/app.py", "tests/helper.py"], skip_tests=True)
            self.assertEqual({f.path for f in kept.findings}, {"src/app.py"})
            self.assertEqual(self.run_cli("scan", "src/pq.go", "docs", "--fail-on", "hndl")[0], 0)
            self.assertEqual(self.run_cli("scan", "src/pq.go", "src/kex.go",
                                          "--fail-on", "hndl")[0], 1)
            self.assertEqual(self.run_cli("scan", "src", "nope")[0], 2)
            self.assertEqual(self.run_cli("scan", "src", "https://example.invalid/x.git")[0], 2)
        finally:
            os.chdir(here)

    def test_block_comments(self):
        text = "/*\n rsa.GenerateKey(rand.Reader, 1024)\n*/\nk, _ := rsa.GenerateKey(r, 2048)\n"
        self.assertEqual([(f.line, f.label) for f in scan_text(text, "a.go")], [(4, "RSA-2048")])
        self.assertEqual(len(scan_text(text, "a.go", include_comments=True)), 2)

    def test_clean_tree(self):
        with tempfile.TemporaryDirectory() as empty:
            with open(os.path.join(empty, "a.py"), "w") as fh:
                fh.write("print('hello')\n")
            text = report.to_text(scan(empty))
            self.assertIn("No quantum-vulnerable public-key cryptography found.", text)


if __name__ == "__main__":
    unittest.main()
