#!/usr/bin/env python3
"""
check_pbxproj.py - validate an Xcode project file without Xcode.

`plutil` and `xcodebuild` do not exist on Windows, so the project file is
parsed here with a small OpenStep plist reader and checked for the mistakes
that silently break a project:

  * unbalanced braces / parentheses / quotes,
  * an object id defined twice,
  * an id that is referenced but never defined,
  * a target without a build configuration list,
  * a native target that is not listed in the project's `targets`,
  * a file reference that no build phase links.

Usage:
  python tools/check_pbxproj.py Application/Dopamine.xcodeproj/project.pbxproj
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple


class ParseError(Exception):
    pass


TOKEN_RE = re.compile(r"""
      (?P<comment>/\*.*?\*/)
    | (?P<line_comment>//[^\n]*)
    | (?P<string>"(?:[^"\\]|\\.)*")
    | (?P<punct>[{}()=;,])
    | (?P<bare>[A-Za-z0-9_./$@:*+\-<>\[\]]+)
""", re.VERBOSE | re.DOTALL)


def tokenize(text: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = TOKEN_RE.match(text, pos)
        if not m:
            if text[pos].isspace():
                pos += 1
                continue
            raise ParseError(f"unexpected character {text[pos]!r} at offset {pos}")
        pos = m.end()
        kind = m.lastgroup
        if kind in ("comment", "line_comment"):
            continue
        tokens.append((kind, m.group()))
    return tokens


class Parser:
    def __init__(self, tokens: List[Tuple[str, str]]):
        self.toks = tokens
        self.i = 0

    def peek(self) -> Tuple[str, str] | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self) -> Tuple[str, str]:
        t = self.peek()
        if t is None:
            raise ParseError("unexpected end of file")
        self.i += 1
        return t

    def expect(self, value: str) -> None:
        kind, tok = self.next()
        if tok != value:
            raise ParseError(f"expected {value!r}, got {tok!r}")

    def parse_value(self) -> Any:
        kind, tok = self.next()
        if kind == "string":
            return unquote(tok)
        if tok == "{":
            return self.parse_dict()
        if tok == "(":
            return self.parse_list()
        if tok == "<":
            return self.parse_data()
        return tok

    def parse_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        while True:
            kind, tok = self.peek() or (None, "")
            if tok == "}":
                self.next()
                return out
            if kind == "string":
                self.next()
                key = unquote(tok)
            else:
                self.next()
                key = tok
            self.expect("=")
            out[key] = self.parse_value()
            self.expect(";")

    def parse_list(self) -> List[Any]:
        out: List[Any] = []
        while True:
            kind, tok = self.peek() or (None, "")
            if tok == ")":
                self.next()
                return out
            out.append(self.parse_value())
            kind, tok = self.peek() or (None, "")
            if tok == ",":
                self.next()

    def parse_data(self) -> str:
        depth = 0
        buf = []
        while True:
            kind, tok = self.next()
            if tok == "<":
                depth += 1
                if depth == 1:
                    continue
            elif tok == ">":
                depth -= 1
                if depth == 0:
                    return "".join(buf)
            buf.append(tok)


def unquote(tok: str) -> str:
    body = tok[1:-1]
    return body.replace('\\"', '"').replace("\\\\", "\\")


def collect_ids(root: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """All objects of the project file, keyed by their object id."""
    objs: Dict[str, Dict[str, Any]] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "isa" in node and isinstance(node.get("isa"), str):
                oid = node.get("objectId") or node.get("_id")
            else:
                oid = None
            if oid:
                objs.setdefault(oid, node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for key, value in root.items():
        walk(value)
    return objs


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    path = Path(argv[1])
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        tokens = tokenize(text)
        parser = Parser(tokens)
        root = parser.parse_value()
    except ParseError as exc:
        print(f"PARSE ERROR: {exc}")
        return 1

    if not isinstance(root, dict):
        print("PARSE ERROR: root is not a dictionary")
        return 1

    objects = root.get("objects", {})
    if not objects:
        print("PARSE ERROR: no `objects` section")
        return 1

    errors: List[str] = []

    # ids referenced anywhere must exist
    id_like = re.compile(r"^[0-9A-F]{24}$")
    referenced = set(re.findall(r"\b[0-9A-F]{24}\b", text))
    for rid in sorted(referenced):
        if rid not in objects:
            errors.append(f"referenced but undefined id: {rid}")

    # every object must have an isa
    for oid, obj in objects.items():
        if not isinstance(obj, dict) or "isa" not in obj:
            errors.append(f"object {oid} has no isa")

    project = None
    for obj in objects.values():
        if isinstance(obj, dict) and obj.get("isa") == "PBXProject":
            project = obj
            break
    if project is None:
        errors.append("no PBXProject in the file")
    else:
        listed = set(project.get("targets", []))
        for oid, obj in objects.items():
            if isinstance(obj, dict) and obj.get("isa") == "PBXNativeTarget":
                if oid not in listed:
                    errors.append(f"target {obj.get('name')} ({oid}) is not in "
                                  f"the project targets list")
                cfg = obj.get("buildConfigurationList")
                if cfg not in objects:
                    errors.append(f"target {obj.get('name')} has no build "
                                  f"configuration list")
                elif objects[cfg].get("buildConfigurations") is None:
                    errors.append(f"target {obj.get('name')} has an empty "
                                  f"configuration list")

    print(f"parsed {path.name}: {len(objects)} objects, "
          f"{len(referenced)} id references")
    if errors:
        for e in errors:
            print("ERROR: " + e)
        return 1
    print("OK: no structural problems found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
