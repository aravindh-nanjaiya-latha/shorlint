# shorlint

Find the public-key cryptography in a code tree that a quantum computer will break, and
export it as a CycloneDX cryptography bill of materials (CBOM).

RSA, ECDSA, ECDH, EdDSA, X25519, DSA and Diffie-Hellman all fall to Shor's algorithm. The
first step of any post-quantum migration is knowing where they are used. `shorlint` answers
that with one command, no dependencies and no network access.

```
$ shorlint scan .
QUANTUM-VULNERABLE: 14 hits in 6 files
  Where: 12 in production code, 2 in tests
  What:  6 calls, 1 config entry, 1 key or certificate, 6 references (imports, type names)
  Risk:  6 key exchange / encryption, or use unknown (harvest-now-decrypt-later: migrate first)
         8 signatures / authentication (migrate before quantum computers arrive)

  Algorithm   Active  Refs  Files  Risk    Migrate to
  Ed25519          3     5      2  sig     ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots
  ECDH             1     1      2  HNDL    ML-KEM-768 (FIPS 203), ideally as a hybrid such as X25519MLKEM768
  RSA-2048         2     0      2  either  ML-KEM-768 for encryption/key exchange, ML-DSA-65 for signatures
  ECDH-P-256       1     0      1  HNDL    ML-KEM-768 (FIPS 203), ideally as a hybrid such as X25519MLKEM768
  RSA-ENC          1     0      1  HNDL    ML-KEM-768 (FIPS 203), ideally as a hybrid such as X25519MLKEM768

Where to start (production files, most active first):
  File                   Active  Refs  Algorithms
  app/auth/tokens.py          2     4  Ed25519
  app/payments/vault.py       2     0  RSA-2048, RSA-ENC
  app/session.go              1     1  ECDH, ECDH-P-256
  deploy/nginx.conf           1     0  ECDH
  deploy/server.pem           1     0  RSA-2048

POST-QUANTUM / HYBRID already in use: 1 hit
  Algorithm       Active  Refs  Files
  X25519MLKEM768       1     0      1

Findings (references are summarised per file; --all lists every line):
  app/auth/tokens.py:8  Ed25519  [use]  return signing_key.sign(claims)
  app/auth/tokens.py:12  Ed25519  [use]  public_key.verify(token, claims)
  app/auth/tokens.py  + 4 references to Ed25519 (imports, type names)
  app/payments/vault.py:5  RSA-2048  [use]  return rsa.generate_private_key(public_exponent=65537, key_size=2048)
  app/session.go:9  ECDH-P-256  [use]  return ecdh.P256().GenerateKey(rand.Reader)
  deploy/nginx.conf:3  ECDH  [config]  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;
  deploy/nginx.conf:4  X25519MLKEM768  [config]  ssl_ecdh_curve X25519MLKEM768;
  deploy/server.pem:1  RSA-2048  [key]  -----BEGIN CERTIFICATE-----
  ...
```

The example is a small made-up project; a few finding lines are trimmed.

## Install

Python 3.9 or newer. Nothing else.

```
pip install .          # gives you the `shorlint` command
python3 -m shorlint ...   # or run it straight from this folder
```

## Use

```
shorlint scan [PATH]                              # readable summary of a folder or file
shorlint scan https://github.com/org/repo.git     # clone to a temp folder, scan, clean up
shorlint scan src deploy/nginx.conf               # several folders or files at once
shorlint scan . --skip-tests                      # production code only
shorlint scan . --all                             # list every reference line too
shorlint scan . -f cbom  -o cbom.json             # CycloneDX 1.6 CBOM
shorlint scan . -f sarif -o shorlint.sarif           # for GitHub code scanning and similar
shorlint scan . -f json  -o shorlint.json            # every finding, machine readable
shorlint algorithms                               # what it knows about
```

| Option | Effect |
|---|---|
| `--fail-on none\|hndl\|vulnerable` | Exit code 1 when such findings exist. Default `none`. References never fail a run. |
| `--baseline JSON` | An earlier `-f json` report. Findings already in it are marked `(baseline)` and do not fail the run. |
| `--skip-tests` | Leave out test directories and test files. |
| `--all` | Text format: list every reference line instead of one summary line per file. |
| `--min-confidence low\|medium\|high` | `low` adds bare mentions (the word "RSA"). `high` drops config entries and inferred calls. Default `medium`. |
| `--exclude GLOB` | Skip a path glob or directory prefix. Repeatable. |
| `--include-comments` | Also report matches on comment lines and Python docstrings. |
| `--include-docs` | Apply code rules to `.md`, `.txt`, `.html`. |
| `--include-vendored` | Also scan `vendor/` and `third_party/`. |
| `--no-git` | Walk the directory instead of using git's file list. |

Inside a git repository the file list comes from git, so `.gitignore` is respected.

### In CI: fail only on new cryptography

```
shorlint scan . -f json -o shorlint-baseline.json      # once, commit this file
shorlint scan . --baseline shorlint-baseline.json --fail-on vulnerable
```

Existing uses stay visible in the report but only a newly added one breaks the build.
Findings are matched by file, algorithm and the line's text, so moving code up or down
does not make it "new".

### As a GitHub Action

```yaml
- uses: actions/checkout@v5
- uses: aravindh-nanjaiya-latha/shorlint@main
  with:
    fail-on: vulnerable                 # none | hndl | vulnerable
    baseline: shorlint-baseline.json    # optional
    sarif: shorlint.sarif               # optional, for upload to code scanning
    args: --skip-tests                  # optional extra options
```

### As a pre-commit hook

```yaml
repos:
  - repo: https://github.com/aravindh-nanjaiya-latha/shorlint
    rev: main
    hooks:
      - id: shorlint
```

The hook scans only the files in the commit and blocks it if one of them uses a
quantum-vulnerable algorithm. Add `args: [--baseline, shorlint-baseline.json]` to allow
what is already there.

## What it finds

- **API calls** in Python, Go, Java/Kotlin, JavaScript/TypeScript, C/C++ (OpenSSL), Rust,
  C#, Swift, Ruby and PHP, with the key size or curve when it is nearby. Beyond the
  standard libraries this covers Bouncy Castle, PyNaCl, python-ecdsa, paramiko,
  node-forge, elliptic, tweetnacl, noble and Apple's CryptoKit and Security framework.
- **Command lines** in shell scripts, Dockerfiles and CI files: `openssl genrsa`,
  `openssl req -newkey rsa:4096`, `openssl ecparam`, `ssh-keygen -t rsa -b 4096` and so on.
- **Configuration**: TLS cipher suites, SSH key-exchange and host-key algorithms, JWT/JOSE
  algorithm names, named curves, and key settings in Terraform, cert-manager and AWS KMS
  (`algorithm = "RSA"`, `ECC_NIST_P256`).
- **Key material**: PEM certificates and keys, binary DER files and OpenSSH public keys.
  The certificate or key is parsed, so an RSA certificate is reported as `RSA-2048`, not
  just "RSA".
- **Post-quantum and hybrid algorithms** already in use (ML-KEM, ML-DSA, SLH-DSA,
  X25519MLKEM768 and others), so repeated scans show migration progress.

## How a hit is classified

Every hit has a kind. The first three are "active"; the last is not.

| Kind | Meaning | Example |
|---|---|---|
| `use` | A call that creates or uses a key. | `Ed25519PrivateKey.generate()`, `key.sign(data)` |
| `config` | An algorithm chosen by name in configuration or a constant. | `ssl_ciphers ECDHE-RSA-...`, `'RS256'` |
| `key` | An actual key or certificate in the tree. | a `.pem` file, an `ssh-rsa AAAA...` line |
| `reference` | The algorithm's type is named but nothing happens on that line. | an import, `def f(key: Ed25519PublicKey)` |

References show how far a key type spreads through the code, which matters for the size
of a migration, but they are not separate uses. They are counted in their own column,
summarised one line per file, left out of SARIF, and never fail `--fail-on`.

Calls such as `key.sign(...)` do not name an algorithm. `shorlint` attributes them to the key
type the same file refers to, when the receiver's name looks like a key (`key`,
`private_key`, `signer`, `peer`...) and the file refers to only one candidate algorithm.
These hits carry the rule id `inferred-key-method` and medium confidence.

## Reading the risk column

| Risk | Meaning |
|---|---|
| `HNDL` | Key exchange or encryption. Traffic recorded today can be decrypted later ("harvest now, decrypt later"), so this is urgent now. |
| `sig` | Signatures. Only at risk once a quantum computer exists, but keys, certificates and firmware roots live a long time. |
| `either` | A key was generated or loaded and the use is not visible on that line. Counted with `HNDL` to stay on the safe side. |

## Suppressing a finding

```python
key = RSA.generate(2048)  # shorlint:ignore
```

Put `shorlint:ignore-file` in the first five lines of a file to skip the whole file.

## Limits

This is a pattern-based scanner, not a compiler.

- It does not follow data flow across files. A key size set in a variable far from the
  call is missed, and a `key.sign(...)` call is only attributed when its own file names
  the key type.
- The `key.sign(...)` inference is a naming heuristic. A non-cryptographic object called
  `key` with a `verify` method, in a file that also imports a key type, would be a false
  hit.
- It sees source, not binaries or dependencies. Cryptography inside a library you call is
  not counted unless the library's source is in the tree.
- Comment detection is line-based. Whole-line comments, Python docstrings and `/* ... */`
  blocks are skipped, but a comment at the end of a code line, or text inside another
  multi-line string, can match.
- When a key is created without a size on the same line, the size is looked for on the
  next three lines. An unrelated number such as 2048 there would be picked up.
- Symmetric ciphers and hashes (AES, SHA-2) are out of scope. They are weakened, not
  broken, by quantum attacks.
- Encrypted private keys are reported by type only, since the contents cannot be read.

## Accuracy

`tests/corpus` holds small labelled files in Python, Go, Java, TypeScript, Swift, shell,
Terraform, YAML and server configuration. Every line that must be reported carries an
`expect: LABEL/kind` comment and every other line must stay silent. The test suite checks
all of it on each run: currently 53 expected hits and 81 lines that must not be flagged,
with no misses and no false hits.

That is a regression check on cases the rules were written for, not a measurement on
unseen code. On real repositories expect some noise, mostly from the limits listed above.

## Related tools

- [cbomkit/sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) and
  [cbomkit](https://github.com/cbomkit/cbomkit) analyse Java and Python with real language
  parsers, so they are more precise on those languages. They need a SonarQube server or a
  Docker stack.
- [angga-22/pqinv](https://github.com/angga-22/pqinv) and
  [cagataycode/pqinventory](https://github.com/cagataycode/pqinventory) are Go tools that
  also probe live systems: TLS and SSH endpoints, identity-provider metadata, key files on
  a machine.

`shorlint` only reads source trees. It is aimed at the first pass: one command with no
install beyond Python, many languages and configuration formats at once, and a report
that separates real uses from places that merely name a key type.

## Development

```
python3 -m unittest discover -s tests
```

| File | Role |
|---|---|
| `shorlint/rules.py` | Algorithm catalogue and the detection rules (one regular expression each). |
| `shorlint/keys.py` | Reads PEM, DER and OpenSSH key material to get the algorithm and size. |
| `shorlint/scanner.py` | Walks the tree, applies rules line by line, classifies each hit. |
| `shorlint/report.py` | Text, JSON, CBOM and SARIF output. |
| `shorlint/cli.py` | Command line. |

To add a rule, add a line to `RULES` in `rules.py` and a labelled line to a file in
`tests/corpus`.

CI (`.github/workflows/tests.yml`) runs the tests on Linux, macOS and Windows.

The CBOM and SARIF output were validated against the official CycloneDX 1.6 and
SARIF 2.1.0 JSON schemas.
