# Changelog

## 0.3.0

- About 50 new rules: `openssl` and `ssh-keygen` command lines in scripts and Dockerfiles,
  Terraform / cert-manager / AWS KMS key settings, Swift CryptoKit and Security framework,
  Bouncy Castle, PyNaCl, python-ecdsa, paramiko, node-forge, elliptic, tweetnacl and noble.
- `/* ... */` block comments are skipped in C-like languages.
- `shorlint scan` accepts several files or directories, which makes it usable as a
  pre-commit hook (`.pre-commit-hooks.yaml`).
- GitHub Action (`action.yml`).
- Labelled accuracy corpus in `tests/corpus`, checked on every test run.
- CI no longer asks for Python 3.9 on Ubuntu, where it is no longer available.

## 0.2.0

- Hits are classified as `use`, `config`, `key` or `reference`, and as production or test.
- `key.sign(...)`, `key.verify(...)` and similar calls are attributed to the key type the
  file refers to.
- "Where to start" list of production files.
- `--baseline`, `--skip-tests`, `--all`, and scanning from a git URL.
- Python docstrings are skipped.

## 0.1.0

- First version: rules for nine languages plus TLS, SSH and JOSE configuration, key and
  certificate parsing, and text, JSON, CycloneDX 1.6 CBOM and SARIF output.
