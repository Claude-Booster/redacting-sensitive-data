#!/usr/bin/env python3
"""Deterministic reference redactor for the redacting-sensitive-data skill.

Usage:  python -B redact.py INPUT [--report] [--policy POLICY.json]

Read-only: never writes files and has no network access. Redacted text goes
to stdout; with --report a JSON report goes to stdout instead. The report
never contains matched values, only type, line, column, length and token.

Exit codes: 0 = fully sanitized, 2 = fail-closed (NOT FULLY SANITIZED).
Patterns live in ../data/patterns.json; this file holds no detection regexes.
"""
import bisect
import json
import re
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "patterns.json"
FAIL_CLOSED = 2
TOKEN_RE = re.compile(r"\[[A-Z0-9_]+_\d+\]$")  # our own output tokens are never re-redacted


class FailClosed(Exception):
    pass


def luhn_ok(text):
    digits = [int(c) for c in text if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(text):
    s = text.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in moved)
    return int(num) % 97 == 1


def ipv4_ok(text):
    parts = text.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts)


VALIDATORS = {
    "none": lambda t: True,
    "luhn": luhn_ok,
    "iban": iban_ok,
    "ipv4": ipv4_ok,
}


def check_policy(policy):
    """Validate policy structure; raise FailClosed on anything unexpected."""
    if not isinstance(policy, dict):
        raise FailClosed("policy must be a JSON object")
    for key in ("disable", "allowlist"):
        v = policy.get(key, [])
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise FailClosed("policy.%s must be a list of strings" % key)
    custom = policy.get("custom", [])
    if not isinstance(custom, list):
        raise FailClosed("policy.custom must be a list")
    for c in custom:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) \
                or not isinstance(c.get("regex"), str):
            raise FailClosed("each custom entry needs string id and regex")
        if not isinstance(c.get("type", "CUSTOM"), str):
            raise FailClosed("custom type must be a string")
        if type(c.get("group", 0)) is not int or c.get("group", 0) < 0:
            raise FailClosed("custom group must be a non-negative integer")


def load_catalog(policy):
    check_policy(policy)
    catalog = json.loads(DATA.read_text(encoding="utf-8"))
    disabled = set(policy.get("disable", []))
    pats = [p for p in catalog["patterns"] if p["id"] not in disabled]
    for c in policy.get("custom", []):
        label = re.sub(r"[^A-Z0-9_]", "_", c.get("type", "CUSTOM").upper()) or "CUSTOM"
        pats.append({"id": c["id"], "type": label,
                     "regex": c["regex"], "group": c.get("group", 0),
                     "validator": "none", "severity": "high",
                     "confidence": "medium"})
    for p in pats:
        p["_re"] = re.compile(p["regex"])
        if p["group"] > p["_re"].groups:
            raise FailClosed("pattern %s: group %d does not exist" % (p["id"], p["group"]))
    return pats, catalog.get("max_input_bytes", 5000000)


def read_text(path, limit):
    p = Path(path)
    if not p.is_file():
        raise FailClosed("input path is missing or not a regular file")
    raw = p.read_bytes()
    if len(raw) > limit:
        raise FailClosed("input exceeds size limit; not scanned")
    if b"\x00" in raw:
        raise FailClosed("binary content; cannot be fully parsed")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FailClosed("not valid UTF-8; cannot be fully parsed")


GLUE = {"ipv4": ".", "luhn": "-"}


def glued(text, start, end, sep):
    """True if the span touches a longer number: a digit, or sep plus digit."""
    before = text[start - 1:start] if start else ""
    after = text[end:end + 1]
    if before.isdigit() or after.isdigit():
        return True
    if before == sep and start >= 2 and text[start - 2].isdigit():
        return True
    return after == sep and text[end + 1:end + 2].isdigit()


def find_matches(text, pats, allow):
    found = []
    for prio, p in enumerate(pats):
        check = VALIDATORS[p["validator"]]
        for m in p["_re"].finditer(text):
            g = p["group"]
            start, end = m.span(g)
            value = text[start:end]
            if start == end or value in allow or TOKEN_RE.match(value) or not check(value):
                continue
            sep = GLUE.get(p["validator"])
            if sep and glued(text, start, end, sep):
                continue
            found.append((prio, start, end, p, value))
    found.sort(key=lambda f: (f[0], -(f[2] - f[1]), f[1]))
    chosen, taken = [], bytearray(len(text))
    for f in found:
        if taken.find(1, f[1], f[2]) == -1:
            taken[f[1]:f[2]] = b"\x01" * (f[2] - f[1])
            chosen.append(f)
    chosen.sort(key=lambda f: f[1])
    return chosen


def redact(text, pats, allow):
    """Return (redacted_text, findings). Tokens are consistent per value."""
    tokens, counters, findings, out, pos = {}, {}, [], [], 0
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    for _, start, end, p, value in find_matches(text, pats, allow):
        key = (p["type"], value)
        if key not in tokens:
            counters[p["type"]] = counters.get(p["type"], 0) + 1
            tokens[key] = "[%s_%d]" % (p["type"], counters[p["type"]])
        line = bisect.bisect_right(starts, start)
        col = start - starts[line - 1] + 1
        findings.append({"type": p["type"], "pattern": p["id"], "line": line,
                         "col": col, "length": end - start,
                         "severity": p["severity"],
                         "confidence": p["confidence"], "token": tokens[key]})
        out.append(text[pos:start])
        out.append(tokens[key])
        pos = end
    out.append(text[pos:])
    return "".join(out), findings


def run(path, policy):
    pats, limit = load_catalog(policy)
    allow = set(policy.get("allowlist", []))
    text = read_text(path, limit)
    clean, findings = redact(text, pats, allow)
    residual = len(find_matches(clean, pats, allow))
    by_type = {}
    for f in findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
    report = {"status": "sanitized" if residual == 0 else "NOT FULLY SANITIZED",
              "total": len(findings), "by_type": by_type,
              "residual_after_pass": residual, "findings": findings}
    return clean, report, residual


def main(argv):
    args = argv[1:]
    want_report = "--report" in args
    policy_path = None
    if "--policy" in args:
        i = args.index("--policy")
        if i + 1 >= len(args):
            sys.stderr.write("--policy needs a path\n")
            return FAIL_CLOSED
        policy_path = args[i + 1]
        del args[i:i + 2]
    args = [a for a in args if a != "--report"]
    if len(args) != 1:
        sys.stderr.write("usage: redact.py INPUT [--report] [--policy FILE]\n")
        return FAIL_CLOSED
    try:
        policy = {}
        if policy_path:
            policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        clean, report, residual = run(args[0], policy)
    except (FailClosed, OSError, ValueError, re.error, KeyError, IndexError, TypeError, AttributeError) as exc:
        sys.stderr.write("NOT FULLY SANITIZED: %s\n" % exc)
        return FAIL_CLOSED
    payload = json.dumps(report, indent=2) + "\n" if want_report else clean
    sys.stdout.buffer.write(payload.encode("utf-8"))
    return 0 if residual == 0 else FAIL_CLOSED


if __name__ == "__main__":
    sys.exit(main(sys.argv))
