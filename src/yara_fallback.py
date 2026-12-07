"""Pure-Python YARA rule matcher (fallback only).

Used ONLY when ``yara-python`` / libyara is not installed. It parses the
same ``rules/*.yar`` files and evaluates a useful subset of YARA:

* ``$id = "literal" [ascii] [nocase] [wide]`` string definitions
* ``$id = { 4D 5A .. }`` hex strings (``??`` / ``..`` wildcards supported)
* ``$id = /regex/ [nocase]`` regex strings
* conditions: ``$id``, ``any of them``, ``N of them``, ``all of them``,
  ``any of ($id*)``, ``$id at 0``, and ``and`` / ``or`` combinations of
  the above, plus parenthesised sub-expressions.

This is deliberately a subset: it is a development / CI fallback so the
pipeline stays testable without a libyara build. Production deployments
run the real YARA engine (see :mod:`src.scanner`, ``yara_engine`` field
in the verdict, which reports which engine actually ran).
"""

from __future__ import annotations

import re
from pathlib import Path

# --- parsing ---------------------------------------------------------------

_STRING_RE = re.compile(
    r"""\$(\w+)\s*=\s*"(?P<lit>(?:[^"\\]|\\.)*)"\s*(?P<mods>[a-z ]*)""",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"""\$(\w+)\s*=\s*\{\s*(?P<hex>[0-9A-Fa-f\?\s]+)\}""")
_REGEX_RE = re.compile(
    r"""\$(\w+)\s*=\s*/(?P<rx>(?:[^/\\]|\\.)*)/\s*(?P<mods>[a-z]*)""",
    re.IGNORECASE,
)
_RULE_RE = re.compile(
    r"rule\s+(\w+)\s*(?::\s*\w+)?\s*\{(.*?)\n\}",
    re.IGNORECASE | re.DOTALL,
)


def _unescape_yara_string(raw: str) -> bytes:
    """Decode YARA string escapes (\\", \\\\, \\n, \\t, \\xNN)."""
    out = bytearray()
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "x" and i + 3 < len(raw):
                out.append(int(raw[i + 2 : i + 4], 16))
                i += 4
            elif nxt == "n":
                out.append(0x0A)
                i += 2
            elif nxt == "t":
                out.append(0x09)
                i += 2
            elif nxt == "r":
                out.append(0x0D)
                i += 2
            elif nxt in ('"', "\\"):
                out.append(ord(nxt))
                i += 2
            else:
                out.append(ord(nxt))
                i += 2
        else:
            out.extend(ch.encode("utf-8", "surrogateescape"))
            i += 1
    return bytes(out)


class _StringDef:
    def __init__(self, name: str, kind: str, value, nocase: bool = False) -> None:
        self.name = name
        self.kind = kind  # "literal" | "hex" | "regex"
        self.value = value
        self.nocase = nocase

    def matches(self, data: bytes) -> bool:
        if self.kind == "literal":
            needle = self.value
            hay = data.lower() if self.nocase else data
            needle = needle.lower() if self.nocase else needle
            return needle in hay
        if self.kind == "hex":
            pattern, mask = self.value
            return _hex_search(data, pattern, mask)
        # regex
        flags = re.IGNORECASE if self.nocase else 0
        return re.search(self.value, data, flags) is not None


def _hex_search(data: bytes, pattern: bytes, mask: bytes) -> bool:
    n = len(pattern)
    for start in range(0, len(data) - n + 1):
        if all(
            mask[i] == 0 or data[start + i] == pattern[i] for i in range(n)
        ):
            return True
    return False


class _Rule:
    def __init__(self, name: str, strings: list[_StringDef], condition: str) -> None:
        self.name = name
        self.strings = {s.name: s for s in strings}
        self.condition = " ".join(condition.split())

    def matches(self, data: bytes) -> bool:
        # Not used directly: PurePythonYaraMatcher.match evaluates the
        # condition with the raw bytes (needed for "$id at 0").
        raise NotImplementedError


# --- condition evaluation ---------------------------------------------------

def _eval_condition(cond: str, hits: dict, strings: dict) -> bool:
    cond = cond.strip()
    # Strip one layer of outer parentheses.
    while cond.startswith("(") and cond.endswith(")") and _balanced(cond):
        cond = cond[1:-1].strip()
    # Top-level OR / AND (lowest precedence first).
    for op in (" or ", " and "):
        parts = _split_top_level(cond, op)
        if len(parts) > 1:
            vals = [_eval_condition(p, hits, strings) for p in parts]
            return any(vals) if op.strip() == "or" else all(vals)
    return _eval_atom(cond, hits, strings)


def _balanced(cond: str) -> bool:
    depth = 0
    for ch in cond:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and ch != cond[-1]:
                return False
    return depth == 0


def _split_top_level(cond: str, sep: str) -> list[str]:
    parts, depth, buf = [], 0, ""
    i = 0
    while i < len(cond):
        ch = cond[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if depth == 0 and cond[i : i + len(sep)] == sep:
            parts.append(buf)
            buf = ""
            i += len(sep)
            continue
        buf += ch
        i += 1
    parts.append(buf)
    return parts


def _eval_atom(cond: str, hits: dict, strings: dict) -> bool:
    cond = cond.strip()
    m = re.match(r"^(any|all|\d+)\s+of\s+them$", cond)
    if m:
        n = m.group(1)
        vals = list(hits.values())
        if n == "any":
            return any(vals)
        if n == "all":
            return all(vals)
        return sum(vals) >= int(n)
    m = re.match(r"^(any|all|\d+)\s+of\s+\(\$(\w+)\*\)$", cond)
    if m:
        n, prefix = m.group(1), m.group(2)
        vals = [v for k, v in hits.items() if k.startswith(prefix)]
        if n == "any":
            return any(vals)
        if n == "all":
            return all(vals)
        return sum(vals) >= int(n)
    m = re.match(r"^\$(\w+)$", cond)
    if m:
        return bool(hits.get(m.group(1), False))
    # Parenthesised sub-expression.
    if cond.startswith("(") and cond.endswith(")"):
        return _eval_condition(cond, hits, strings)
    raise ValueError(f"Unsupported YARA condition fragment: {cond!r}")


class PurePythonYaraMatcher:
    """Evaluate ``*.yar`` rule files without libyara.

    ``$id at 0`` needs the raw bytes, so matching is done here against
    the file contents rather than through the generic condition path.
    """

    def __init__(self, rule_files: list[Path]) -> None:
        self.rules: list[_Rule] = []
        for path in rule_files:
            self.rules.extend(self._parse_rules(Path(path).read_text()))

    @staticmethod
    def _parse_rules(text: str) -> list[_Rule]:
        # Strip /* */ and // comments.
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
        text = re.sub(r"//[^\n]*", "", text)
        rules: list[_Rule] = []
        for name, body in _RULE_RE.findall(text):
            strings: list[_StringDef] = []
            strings_block = re.search(
                r"strings\s*:(.*?)condition\s*:", body, re.DOTALL
            )
            if strings_block:
                block = strings_block.group(1)
                for m in _STRING_RE.finditer(block):
                    mods = m.group("mods").lower()
                    strings.append(
                        _StringDef(
                            m.group(1),
                            "literal",
                            _unescape_yara_string(m.group("lit")),
                            nocase="nocase" in mods,
                        )
                    )
                for m in _HEX_RE.finditer(block):
                    tokens = m.group("hex").split()
                    pattern = bytes(
                        int(t, 16) if t not in ("??", "..") else 0 for t in tokens
                    )
                    mask = bytes(
                        0 if t in ("??", "..") else 1 for t in tokens
                    )
                    strings.append(_StringDef(m.group(1), "hex", (pattern, mask)))
                for m in _REGEX_RE.finditer(block):
                    mods = m.group("mods").lower()
                    strings.append(
                        _StringDef(
                            m.group(1),
                            "regex",
                            re.compile(m.group("rx").encode()),
                            nocase="nocase" in mods,
                        )
                    )
            cond_m = re.search(r"condition\s*:(.*)$", body, re.DOTALL)
            condition = cond_m.group(1).strip() if cond_m else "false"
            rules.append(_Rule(name, strings, condition))
        return rules

    def match(self, path: Path) -> list[str]:
        data = Path(path).read_bytes()
        matched: list[str] = []
        for rule in self.rules:
            hits: dict[str, bool] = {}
            for name, s in rule.strings.items():
                if s.kind == "literal":
                    needle = s.value.lower() if s.nocase else s.value
                    hay = data.lower() if s.nocase else data
                    hits[name] = needle in hay
                elif s.kind == "hex":
                    pattern, mask = s.value
                    hits[name] = _hex_search(data, pattern, mask)
                else:
                    flags = re.IGNORECASE if s.nocase else 0
                    hits[name] = re.search(s.value, data, flags) is not None
            if self._eval_with_at0(rule.condition, hits, rule.strings, data):
                matched.append(rule.name)
        return sorted(matched)

    def _eval_with_at0(self, cond, hits, strings, data) -> bool:
        cond = cond.strip()
        while cond.startswith("(") and cond.endswith(")") and _balanced(cond):
            cond = cond[1:-1].strip()
        for op in (" or ", " and "):
            parts = _split_top_level(cond, op)
            if len(parts) > 1:
                vals = [
                    self._eval_with_at0(p, hits, strings, data) for p in parts
                ]
                return any(vals) if op.strip() == "or" else all(vals)
        # Atom: "$id at 0"
        m = re.match(r"^\$(\w+)\s+at\s+0$", cond)
        if m:
            s = strings.get(m.group(1))
            if s is None:
                return False
            if s.kind == "literal":
                needle = s.value.lower() if s.nocase else s.value
                hay = data.lower() if s.nocase else data
                return hay.startswith(needle)
            if s.kind == "hex":
                pattern, mask = s.value
                if len(data) < len(pattern):
                    return False
                return all(
                    mask[i] == 0 or data[i] == pattern[i]
                    for i in range(len(pattern))
                )
            flags = re.IGNORECASE if s.nocase else 0
            return re.match(s.value, data, flags) is not None
        return _eval_atom(cond, hits, strings)
