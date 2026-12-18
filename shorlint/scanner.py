"""Walk a tree and find cryptographic algorithm usage."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, asdict
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from . import keys
from .rules import (ALGORITHMS, CONFIDENCE_RANK, CURVE_RE, HIGH, KEYSIZE_RE, MEDIUM, PREFILTER,
                    RULES, normalize_curve, param_for)

MAX_BYTES = 2 * 1024 * 1024
LOOKAHEAD = 3           # extra lines searched for a key size / curve after a keygen call
IGNORE_LINE = "shorlint:ignore"
IGNORE_FILE = "shorlint:ignore-file"

# What a finding is evidence of. "reference" = an import, type annotation or bare mention:
# the algorithm is named but nothing is created, signed or encrypted on that line.
USE, CONFIG, KEY, REFERENCE = "use", "config", "key", "reference"
_KIND_RANK = {REFERENCE: 0, CONFIG: 1, USE: 2, KEY: 3}

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "env",
             ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".next",
             ".gradle", ".idea", ".terraform", "site-packages", "bower_components"}
VENDOR_DIRS = {"vendor", "third_party", "third-party", "thirdparty", "external", "Pods"}
TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "specs", "testdata",
             "fixtures", "e2e", "mocks", "__mocks__"}
TEST_FILE = re.compile(r"(?:^test_.*\.py|_test\.(?:py|go|rb|rs|cc|cpp|c)|"
                       r"\.(?:test|spec)\.[cm]?[jt]sx?|Tests?\.(?:java|kt|cs)|^conftest\.py)$")
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "Cargo.lock",
              "poetry.lock", "Pipfile.lock", "composer.lock", "Gemfile.lock", "uv.lock"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".svg", ".pdf", ".zip",
            ".gz", ".tgz", ".bz2", ".xz", ".7z", ".jar", ".war", ".class", ".so", ".dylib",
            ".dll", ".exe", ".o", ".a", ".pyc", ".woff", ".woff2", ".ttf", ".eot", ".mp3",
            ".mp4", ".mov", ".map", ".wasm", ".bin", ".dat", ".db", ".sqlite", ".ipynb"}
DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm"}
REPORT_MARKERS = (b'"bomFormat": "CycloneDX"', b'"bomFormat":"CycloneDX"',
                  b'"tool": "shorlint"', b"sarif-2.1.0")
DER_EXT = {".der", ".cer", ".crt", ".key", ".p8", ".pk8"}


def is_test_path(rel: str) -> bool:
    parts = rel.replace(os.sep, "/").split("/")
    return bool(set(parts[:-1]) & TEST_DIRS) or bool(TEST_FILE.search(parts[-1]))


@dataclass
class Finding:
    path: str
    line: int
    column: int
    algorithm: str          # id in rules.ALGORITHMS
    parameter: Optional[str]
    rule: str
    confidence: str
    snippet: str
    kind: str = USE         # use | config | key | reference
    scope: str = "prod"     # prod | test
    new: bool = True        # False when it was already in the --baseline report

    @property
    def algo(self):
        return ALGORITHMS[self.algorithm]

    @property
    def active(self) -> bool:
        return self.kind != REFERENCE

    @property
    def label(self) -> str:
        """Display / CBOM name: algorithm name plus its key size or curve."""
        a = self.algo
        if not self.parameter:
            return a.name
        if a.family in ("eddsa", "x25519") or a.id == "hybrid-kem":
            return self.parameter
        return "%s-%s" % (a.name, self.parameter)

    @property
    def fingerprint(self) -> str:
        """Stable across line-number shifts: path + algorithm + the code itself."""
        raw = "|".join([self.path.replace(os.sep, "/"), self.algorithm, self.parameter or "",
                        " ".join(self.snippet.split())])
        return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> Dict:
        d = asdict(self)
        d.update(name=self.label, status=self.algo.status, hndl=self.algo.hndl,
                 primitive=self.algo.primitive, fingerprint=self.fingerprint)
        return d


@dataclass
class ScanResult:
    root: str
    findings: List[Finding]
    files_scanned: int
    files_skipped: int
    baseline: bool = False


def apply_baseline(result: ScanResult, fingerprints: Iterable[str]) -> None:
    """Mark findings already present in an earlier report as not new."""
    seen = Counter(fingerprints)
    for f in result.findings:
        if seen[f.fingerprint] > 0:
            seen[f.fingerprint] -= 1
            f.new = False
    result.baseline = True


# ----------------------------------------------------------------------------- file walk

def _git_files(root: str) -> Optional[List[str]]:
    try:
        out = subprocess.run(
            ["git", "-C", root, "ls-files", "-co", "--exclude-standard", "-z"],
            capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return [p for p in out.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def _excluded(rel: str, excludes: Iterable[str], include_vendored: bool) -> bool:
    parts = rel.replace(os.sep, "/").split("/")
    dirs = set(parts[:-1])
    if dirs & SKIP_DIRS or (not include_vendored and dirs & VENDOR_DIRS):
        return True
    name = parts[-1]
    if name in SKIP_NAMES or name.endswith((".min.js", ".min.css")):
        return True
    if os.path.splitext(name)[1].lower() in SKIP_EXT:
        return True
    posix = "/".join(parts)
    return any(fnmatch.fnmatch(posix, g) or fnmatch.fnmatch(name, g)
               or posix.startswith(g.rstrip("/") + "/") for g in excludes)


def iter_files(root: str, use_git: bool = True, excludes: Iterable[str] = (),
               include_vendored: bool = False) -> Iterator[str]:
    """Yield paths relative to root."""
    excludes = list(excludes)
    listed = _git_files(root) if use_git else None
    if listed is not None:
        for rel in sorted(listed):
            if not _excluded(rel, excludes, include_vendored):
                yield rel
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                         and (include_vendored or d not in VENDOR_DIRS))
        for name in sorted(files):
            # forward slashes everywhere, so reports and baselines match across platforms
            rel = os.path.relpath(os.path.join(base, name), root).replace(os.sep, "/")
            if not _excluded(rel, excludes, include_vendored):
                yield rel


# ----------------------------------------------------------------------------- text scan

_COMMENT = re.compile(r"\s*(?://|/\*|\*(?:\s|/|$)|<!--|#(?!\s*(?:include|define|if|ifdef|ifndef|"
                      r"elif|else|endif|pragma|import|error|undef)\b|!|\[))")
_IMPORT_LINE = re.compile(
    r"\s*(?:from\s+[\w.]+\s+import\b|import\s|use\s+[\w:{]|#\s*include\b|using\s+[\w.]+\s*;"
    r"|(?:const|let|var)\s[^=]*=\s*require\()")
# What follows a type name when it is being called: Name(...), Name.method(...), a::b::new(...)
_CALL_AFTER = re.compile(r"(?:\s*(?:\.|::)\s*\w+|\w+)*\s*\(")
_C_LIKE = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".java", ".kt", ".kts", ".js", ".jsx",
           ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".cs", ".swift", ".php", ".scala", ".m",
           ".mm", ".dart", ".css", ".scss")
_DOCSTRING_OPEN = re.compile(r"\s*[rRbBuU]{0,2}(\"\"\"|''')")


def _python_docstring_lines(lines: List[str]) -> Set[int]:
    """Indexes of lines that belong to a statement-level triple-quoted string."""
    inside: Set[int] = set()
    closing = None
    for i, line in enumerate(lines):
        if closing:
            inside.add(i)
            if closing in line:
                closing = None
            continue
        m = _DOCSTRING_OPEN.match(line)
        if m:
            inside.add(i)
            if line.count(m.group(1)) % 2 == 1:
                closing = m.group(1)
    return inside


def _block_comment_lines(lines: List[str]) -> Set[int]:
    """Indexes of lines inside a /* ... */ block that starts at the beginning of a line."""
    inside: Set[int] = set()
    open_block = False
    for i, line in enumerate(lines):
        if open_block:
            inside.add(i)
            if "*/" in line:
                open_block = False
        elif line.lstrip().startswith("/*") and "*/" not in line:
            inside.add(i)
            open_block = True
    return inside


def _key_findings(lines: List[str], i: int) -> List[Tuple[int, str, Optional[str], str]]:
    """Key material on line i -> [(column, algo, param, rule)]."""
    line = lines[i]
    out = []
    for m in keys.SSH_PUBKEY.finditer(line):
        algo, param = keys.classify_ssh_pubkey(m.group(1), m.group(2))
        out.append((m.start() + 1, algo, param, "ssh-public-key"))
    for m in keys.PEM_BEGIN.finditer(line):
        label = m.group(1)
        body: List[str] = []
        end = "-----END %s-----" % label
        for nxt in lines[i + 1:i + 400]:
            if end in nxt:
                break
            body.append(nxt.strip())
        else:
            body = []
        hit = keys.classify_pem(label, body)
        if hit:
            out.append((m.start() + 1, hit[0], hit[1], "pem-" + label.lower().replace(" ", "-")))
    return out


def _context_param(family: str, window: str) -> Optional[str]:
    if family == "ec":
        m = CURVE_RE.search(window)
        return normalize_curve(m.group(1)) if m else None
    if family in ("rsa", "dh", "dsa"):
        m = KEYSIZE_RE.search(window)
        return m.group(1) if m else None
    return None


def _kind(rule, line: str, match: "re.Match[str]", is_import: bool) -> str:
    if rule.kind in ("import", "mention") or is_import:
        return REFERENCE
    if rule.kind == "config":
        return CONFIG
    if rule.kind == "name":
        called = match.group(0).rstrip().endswith("(") or _CALL_AFTER.match(line, match.end())
        return USE if called else REFERENCE
    return USE


# key.sign(...), peer_key.verify(...): the algorithm is not named on the line, so it is taken
# from the key types the same file refers to, and only when that leaves a single candidate.
_KEY_METHOD = re.compile(
    r"(\w+)\s*\.\s*(sign|verify|exchange|encrypt|decrypt)\s*\(", re.I)
_KEY_RECEIVER = re.compile(r"key|signer|verifier|priv|pub|peer", re.I)
_METHOD_ALGO = {
    "sign": {"rsa": "rsa-sign", "ec": "ecdsa", "eddsa": "eddsa", "dsa": "dsa"},
    "exchange": {"ec": "ecdh", "x25519": "x25519", "dh": "dh"},
    "encrypt": {"rsa": "rsa-enc"},
}
_METHOD_ALGO["verify"] = _METHOD_ALGO["sign"]
_METHOD_ALGO["decrypt"] = _METHOD_ALGO["encrypt"]


def _infer_key_method_uses(lines: List[str], skip: Set[int], found: List[Finding],
                           path: str, scope: str) -> List[Finding]:
    families: Dict[str, Counter] = {}
    for f in found:
        if f.algo.status == "vulnerable":
            families.setdefault(f.algo.family, Counter())[f.parameter] += 1
    if not families:
        return []
    taken = {(f.line, f.algo.family) for f in found}
    out: List[Finding] = []
    for i, line in enumerate(lines):
        if i in skip:
            continue
        for m in _KEY_METHOD.finditer(line):
            if not _KEY_RECEIVER.search(m.group(1)):
                continue
            table = _METHOD_ALGO[m.group(2).lower()]
            candidates = [fam for fam in families if fam in table]
            if len(candidates) != 1 or (i + 1, candidates[0]) in taken:
                continue
            family = candidates[0]
            params = [p for p, _ in families[family].most_common() if p]
            snippet = line.strip()
            out.append(Finding(path, i + 1, m.start(2) + 1, table[family],
                               params[0] if params else None, "inferred-key-method", MEDIUM,
                               snippet[:157] + "..." if len(snippet) > 160 else snippet,
                               USE, scope))
            taken.add((i + 1, family))
    return out


def scan_text(text: str, path: str = "<text>", keys_only: bool = False,
              min_confidence: str = MEDIUM, include_comments: bool = False) -> List[Finding]:
    lines = text.splitlines()
    if any(IGNORE_FILE in l for l in lines[:5]):
        return []
    floor = CONFIDENCE_RANK[min_confidence]
    scope = "test" if is_test_path(path) else "prod"
    docstring: Set[int] = set()
    if not include_comments:
        if path.endswith((".py", ".pyi")):
            docstring = _python_docstring_lines(lines)
        elif path.lower().endswith(_C_LIKE):
            docstring = _block_comment_lines(lines)
    findings: List[Finding] = []
    skip: Set[int] = set()      # lines the key-method inference must not look at
    for i, line in enumerate(lines):
        if IGNORE_LINE in line or len(line) > 20000:
            skip.add(i)
            continue
        # algo id -> parameter -> (rank, column, rule, confidence, kind)
        best: Dict[str, Dict[Optional[str], Tuple[Tuple[int, int], int, str, str, str]]] = {}

        def offer(algo, column, param, rule, conf, kind):
            slot = best.setdefault(algo, {})
            rank = (_KIND_RANK[kind], CONFIDENCE_RANK[conf])
            if param not in slot or rank > slot[param][0]:
                slot[param] = (rank, column, rule, conf, kind)

        if "-----BEGIN " in line or "AAAA" in line:
            for column, algo, param, rule in _key_findings(lines, i):
                offer(algo, column, param, rule, HIGH, KEY)
        commented = not include_comments and (i in docstring or _COMMENT.match(line))
        if commented:
            skip.add(i)
        if not keys_only and not commented:
            is_import = bool(_IMPORT_LINE.match(line))
            for rule in RULES:
                if CONFIDENCE_RANK[rule.confidence] < floor:
                    continue
                family = ALGORITHMS[rule.algo].family
                for m in rule.regex.finditer(line):
                    param = param_for(rule, m)
                    if not param and family in ("ec", "rsa", "dh", "dsa"):
                        if rule.sized:
                            window = "\n".join([line[m.start():]]
                                               + lines[i + 1:i + 1 + LOOKAHEAD])
                            param = _context_param(family, window)
                        elif family == "ec":
                            param = _context_param(family, line)
                    if not param and family in ("eddsa", "x25519"):
                        prefix = "Ed" if family == "eddsa" else "X"
                        hit = m.group(0)
                        param = (prefix + "448" if "448" in hit
                                 else prefix + "25519" if "25519" in hit else None)
                    offer(rule.algo, m.start() + 1, param, rule.id, rule.confidence,
                          _kind(rule, line, m, is_import))
        if not best:
            continue
        # A family-level hit (RSA, EC) is redundant next to a specific one (RSA-SIG, ECDSA),
        # and an unparameterised hit is redundant next to a parameterised one.
        specific = {ALGORITHMS[a].family for a in best if not ALGORITHMS[a].generic}
        snippet = line.strip()
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        for algo, slot in best.items():
            info = ALGORITHMS[algo]
            if info.generic and info.family in specific:
                continue
            if len(slot) > 1:
                slot.pop(None, None)
            for param, (_, column, rule, conf, kind) in slot.items():
                findings.append(Finding(path, i + 1, column, algo, param, rule, conf, snippet,
                                        kind, scope))
    if not keys_only and floor <= CONFIDENCE_RANK[MEDIUM]:
        findings += _infer_key_method_uses(lines, skip, findings, path, scope)
        findings.sort(key=lambda f: (f.line, f.column))
    return findings


def scan_file(root: str, rel: str, include_docs: bool = False, min_confidence: str = MEDIUM,
              include_comments: bool = False) -> Optional[List[Finding]]:
    """Return findings, or None if the file was skipped."""
    full = os.path.join(root, rel)
    try:
        if os.path.islink(full) or not os.path.isfile(full) or os.path.getsize(full) > MAX_BYTES:
            return None
        with open(full, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    ext = os.path.splitext(rel)[1].lower()
    if b"\0" in data[:8192]:
        if ext in DER_EXT:
            hit = keys.classify_der(data)
            if hit:
                return [Finding(rel, 1, 1, hit[0], hit[1], "der-key-material", HIGH,
                                "(binary DER)", KEY, "test" if is_test_path(rel) else "prod")]
            return []
        return None
    head = data[:2048]
    if ext == ".sarif" or (ext == ".json" and any(m in head for m in REPORT_MARKERS)):
        return None             # a generated report (ours or another tool's), not source
    text = data.decode("utf-8", "replace")
    if not PREFILTER.search(text):
        return []
    return scan_text(text, rel, keys_only=(ext in DOC_EXT and not include_docs),
                     min_confidence=min_confidence, include_comments=include_comments)


def scan(root: str, use_git: bool = True, excludes: Iterable[str] = (),
         include_docs: bool = False, include_vendored: bool = False,
         min_confidence: str = MEDIUM, include_comments: bool = False,
         skip_tests: bool = False) -> ScanResult:
    root = os.path.abspath(root)
    if os.path.isfile(root):
        root, names = os.path.dirname(root), [os.path.basename(root)]
    else:
        names = iter_files(root, use_git, excludes, include_vendored)
    findings: List[Finding] = []
    scanned = skipped = 0
    for rel in names:
        if skip_tests and is_test_path(rel):
            continue
        got = scan_file(root, rel, include_docs, min_confidence, include_comments)
        if got is None:
            skipped += 1
            continue
        scanned += 1
        findings.extend(got)
    findings.sort(key=lambda f: (f.path, f.line, f.algorithm))
    return ScanResult(root, findings, scanned, skipped)


def scan_paths(paths: List[str], skip_tests: bool = False, **options) -> ScanResult:
    """Scan several files or directories; paths in the result are relative to the cwd."""
    if len(paths) == 1:
        return scan(paths[0], skip_tests=skip_tests, **options)
    root = os.getcwd()
    merged = ScanResult(root, [], 0, 0)
    for path in paths:
        part = scan(path, **options)
        prefix = os.path.relpath(part.root, root).replace(os.sep, "/")
        for f in part.findings:
            if prefix != ".":
                f.path = prefix + "/" + f.path
            f.scope = "test" if is_test_path(f.path) else "prod"
        merged.findings += [f for f in part.findings
                            if not (skip_tests and f.scope == "test")]
        merged.files_scanned += part.files_scanned
        merged.files_skipped += part.files_skipped
    merged.findings.sort(key=lambda f: (f.path, f.line, f.algorithm))
    return merged
