"""Render a ScanResult as text, JSON, CycloneDX CBOM or SARIF."""
from __future__ import annotations

import datetime
import json
import os
import re
import uuid
from collections import OrderedDict
from typing import Dict, List

from . import __version__
from .rules import ALGORITHMS, PQ_LEVEL, RULES
from .scanner import Finding, ScanResult

TOOL = "shorlint"
NOTE = ("NIST IR 8547 (draft) deprecates 112-bit public-key crypto such as RSA-2048 after 2030 "
        "and disallows all quantum-vulnerable public-key crypto after 2035.")


def _groups(findings: List[Finding]) -> "OrderedDict[str, List[Finding]]":
    groups: Dict[str, List[Finding]] = {}
    for f in findings:
        groups.setdefault(f.label, []).append(f)
    order = sorted(groups, key=lambda k: (-len(groups[k]), k))
    return OrderedDict((k, groups[k]) for k in order)


def summary(result: ScanResult) -> Dict:
    vuln = [f for f in result.findings if f.algo.status == "vulnerable"]
    safe = [f for f in result.findings if f.algo.status != "vulnerable"]
    out = {
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "vulnerable": len(vuln),
        "vulnerable_files": len({f.path for f in vuln}),
        "hndl": sum(1 for f in vuln if f.algo.hndl),
        "signature": sum(1 for f in vuln if not f.algo.hndl),
        "production": sum(1 for f in vuln if f.scope == "prod"),
        "test": sum(1 for f in vuln if f.scope == "test"),
        "by_kind": {k: sum(1 for f in vuln if f.kind == k)
                    for k in ("use", "config", "key", "reference")},
        "post_quantum": len(safe),
    }
    if result.baseline:
        out["new"] = sum(1 for f in vuln if f.new)
    return out


# ----------------------------------------------------------------------------- text

def _table(rows: List[List[str]], right: set) -> List[str]:
    widths = [max(len(r[c]) for r in rows) for c in range(len(rows[0]))]
    out = []
    for r in rows:
        cells = [r[c].rjust(widths[c]) if c in right else r[c].ljust(widths[c])
                 for c in range(len(r))]
        out.append("  " + "  ".join(cells).rstrip())
    return out


def _plural(n: int, one: str, many: str) -> str:
    return "%d %s" % (n, one if n == 1 else many)


def _hotspots(vuln: List[Finding], limit: int = 10) -> List[str]:
    """Production files ranked by real uses, then by references."""
    files: Dict[str, List[Finding]] = {}
    for f in vuln:
        if f.scope == "prod":
            files.setdefault(f.path, []).append(f)
    if len(files) < 2:
        return []
    ranked = sorted(files.items(), key=lambda kv: (-sum(f.active for f in kv[1]),
                                                   -len(kv[1]), kv[0]))
    rows = [["File", "Active", "Refs", "Algorithms"]]
    for path, fs in ranked[:limit]:
        active = sum(f.active for f in fs)
        rows.append([path, str(active), str(len(fs) - active),
                     ", ".join(sorted({f.label for f in fs}))])
    out = ["", "Where to start (production files, most active first):"] + _table(rows, {1, 2})
    if len(ranked) > limit:
        out.append("  ... and %d more files" % (len(ranked) - limit))
    return out


def _finding_lines(findings: List[Finding], show_all: bool, limit: int) -> List[str]:
    out: List[str] = []
    shown = 0
    by_path: Dict[str, List[Finding]] = OrderedDict()
    for f in findings:
        by_path.setdefault(f.path, []).append(f)
    for path, fs in by_path.items():
        for f in fs:
            if not (show_all or f.active):
                continue
            if shown >= limit:
                continue
            shown += 1
            out.append("  %s:%d  %s  [%s]%s  %s" % (f.path, f.line, f.label, f.kind,
                                                    "" if f.new else " (baseline)", f.snippet))
        refs = [f for f in fs if not f.active]
        if refs and not show_all:
            out.append("  %s  + %s to %s (imports, type names)" % (
                path, _plural(len(refs), "reference", "references"),
                ", ".join(sorted({f.label for f in refs}))))
    total = sum(1 for f in findings if show_all or f.active)
    if total > shown:
        out.append("  ... %d more (use --format json for the full list)" % (total - shown))
    return out


def to_text(result: ScanResult, max_findings: int = 200, show_all: bool = False) -> str:
    s = summary(result)
    vuln = [f for f in result.findings if f.algo.status == "vulnerable"]
    safe = [f for f in result.findings if f.algo.status != "vulnerable"]
    out = ["%s %s - quantum-vulnerable cryptography inventory" % (TOOL, __version__),
           "Scanned %d files under %s (%d skipped: binary, too large or unreadable)"
           % (s["files_scanned"], result.root, s["files_skipped"]), ""]
    if not vuln:
        out.append("No quantum-vulnerable public-key cryptography found.")
    else:
        k = s["by_kind"]
        out += ["QUANTUM-VULNERABLE: %s in %s"
                % (_plural(s["vulnerable"], "hit", "hits"),
                   _plural(s["vulnerable_files"], "file", "files")),
                "  Where: %d in production code, %d in tests" % (s["production"], s["test"]),
                "  What:  %s, %s, %s, %s"
                % (_plural(k["use"], "call", "calls"),
                   _plural(k["config"], "config entry", "config entries"),
                   _plural(k["key"], "key or certificate", "keys or certificates"),
                   _plural(k["reference"], "reference (import or type name)",
                           "references (imports, type names)")),
                "  Risk:  %d key exchange / encryption, or use unknown "
                "(harvest-now-decrypt-later: migrate first)" % s["hndl"],
                "         %d signatures / authentication "
                "(migrate before quantum computers arrive)" % s["signature"]]
        if result.baseline:
            out.append("  New since baseline: %d" % s["new"])
        out.append("")
        rows = [["Algorithm", "Active", "Refs", "Files", "Risk", "Migrate to"]]
        for label, fs in _groups(vuln).items():
            a = fs[0].algo
            active = sum(f.active for f in fs)
            rows.append([label, str(active), str(len(fs) - active),
                         str(len({f.path for f in fs})),
                         "either" if a.generic else "HNDL" if a.hndl else "sig", a.advice])
        out += _table(rows, {1, 2, 3})
        out += _hotspots(vuln)
    if safe:
        out += ["", "POST-QUANTUM / HYBRID already in use: %s"
                % _plural(len(safe), "hit", "hits")]
        rows = [["Algorithm", "Active", "Refs", "Files"]]
        for label, fs in _groups(safe).items():
            active = sum(f.active for f in fs)
            rows.append([label, str(active), str(len(fs) - active),
                         str(len({f.path for f in fs}))])
        out += _table(rows, {1, 2, 3})
    if result.findings:
        out += ["", "Findings:" if show_all else
                "Findings (references are summarised per file; --all lists every line):"]
        out += _finding_lines(result.findings, show_all, max_findings)
    if vuln:
        out += ["", NOTE]
    return "\n".join(out) + "\n"


# ----------------------------------------------------------------------------- JSON

def to_json(result: ScanResult) -> str:
    return json.dumps({
        "tool": TOOL, "version": __version__, "root": result.root,
        "summary": summary(result),
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2) + "\n"


# ----------------------------------------------------------------------------- CBOM

def _ref(label: str) -> str:
    return "crypto/algorithm/" + re.sub(r"[^a-z0-9.+]+", "-", label.lower()).strip("-")


def to_cbom(result: ScanResult) -> str:
    """CycloneDX 1.6 with cryptographic-asset components (a CBOM)."""
    components = []
    for label, fs in sorted(_groups(result.findings).items()):
        a, param = fs[0].algo, fs[0].parameter
        props: Dict = {"primitive": a.primitive}
        if param:
            if a.family == "ec":
                props["curve"] = param
            else:
                props["parameterSetIdentifier"] = param
        if a.functions:
            props["cryptoFunctions"] = list(a.functions)
        if a.status == "vulnerable":
            props["nistQuantumSecurityLevel"] = 0
        elif (a.id, param) in PQ_LEVEL:
            props["nistQuantumSecurityLevel"] = PQ_LEVEL[(a.id, param)]
        crypto: Dict = {"assetType": "algorithm", "algorithmProperties": props}
        if a.oid:
            crypto["oid"] = a.oid
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": _ref(label),
            "name": label,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [
                {"location": f.path, "line": f.line, "offset": f.column,
                 "additionalContext": "%s: %s" % (f.kind, f.snippet)} for f in fs]},
            "properties": [
                {"name": "shorlint:quantum-status", "value": a.status},
                {"name": "shorlint:harvest-now-decrypt-later", "value": str(a.hndl).lower()},
            ] + ([{"name": "shorlint:migrate-to", "value": a.advice}] if a.advice else []),
        })
    root_ref = "root-component"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc)
                         .strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [
                {"type": "application", "name": TOOL, "version": __version__}]},
            "component": {"type": "application", "bom-ref": root_ref,
                          "name": os.path.basename(result.root) or result.root},
        },
        "components": components,
        "dependencies": [{"ref": root_ref,
                          "dependsOn": [c["bom-ref"] for c in components]}],
    }
    return json.dumps(bom, indent=2) + "\n"


# ----------------------------------------------------------------------------- SARIF

def to_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0: one result per quantum-vulnerable use. Imports and type names are left
    out, and so is anything already in the baseline, to keep code-scanning UIs quiet."""
    vuln = [f for f in result.findings
            if f.algo.status == "vulnerable" and f.active and f.new]
    used = {f.rule for f in vuln}
    known = {r.id: r for r in RULES}
    rules = []
    for rid in sorted(used):
        algo = ALGORITHMS[known[rid].algo].name if rid in known else "key material"
        rules.append({"id": rid, "name": rid,
                      "shortDescription": {"text": "Quantum-vulnerable cryptography (%s)" % algo},
                      "helpUri": "https://csrc.nist.gov/pubs/ir/8547/ipd"})
    results = []
    for f in vuln:
        a = f.algo
        results.append({
            "ruleId": f.rule,
            "level": "warning" if a.hndl else "note",
            "message": {"text": "%s is breakable by a quantum computer%s. Migrate to %s."
                        % (f.label, " and exposed to harvest-now-decrypt-later" if a.hndl else "",
                           a.advice)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path.replace(os.sep, "/"),
                                     "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": f.line, "startColumn": f.column}}}],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL, "version": __version__, "rules": rules}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2) + "\n"


FORMATS = {"text": to_text, "json": to_json, "cbom": to_cbom, "sarif": to_sarif}
