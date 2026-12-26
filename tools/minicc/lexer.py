"""
Preprocessor and C-subset lexer for tools/minicc (MIT License).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass


@dataclass
class Token:
    kind: str   # ID, NUM, STR, OP, EOF
    val: str
    line: int


KEYWORDS = {
    "void", "char", "short", "int", "long", "unsigned", "signed",
    "const", "static", "extern", "struct", "typedef", "sizeof",
    "if", "else", "while", "for", "break", "continue", "return",
}


def preprocess(path: str, defines: dict[str, str] | None = None) -> str:
    """Minimal C preprocessor supporting #include, #define, #ifdef/#ifndef/#else/#endif."""
    defs: dict[str, str] = {"__MINICC__": "1"}
    if defines:
        defs.update(defines)

    def _pp_file(fpath: str) -> list[str]:
        base = os.path.dirname(os.path.abspath(fpath))
        with open(fpath, "r", encoding="utf-8") as f:
            raw = f.read()
        # Strip /* ... */ comments (preserving newlines)
        raw = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), raw, flags=re.S)
        out: list[str] = []
        cond_stack: list[bool] = []  # True = active branch

        for line in raw.splitlines():
            # Strip // comments outside strings
            s = _strip_line_comment(line)
            st = s.strip()
            active = all(cond_stack)
            if st.startswith("#"):
                parts = st[1:].strip().split(None, 2)
                if not parts:
                    continue
                d = parts[0]
                if d == "ifdef":
                    cond_stack.append(parts[1] in defs)
                elif d == "ifndef":
                    cond_stack.append(parts[1] not in defs)
                elif d == "else":
                    cond_stack[-1] = not cond_stack[-1]
                elif d == "endif":
                    cond_stack.pop()
                elif not active:
                    continue
                elif d == "define":
                    name = parts[1]
                    val = parts[2].strip() if len(parts) > 2 else "1"
                    defs[name] = val
                elif d == "include":
                    inc = parts[1].strip()
                    if inc.startswith('"') and inc.endswith('"'):
                        inc_path = os.path.join(base, inc[1:-1])
                        out.extend(_pp_file(inc_path))
                continue
            if not active:
                out.append("")
                continue
            out.append(_expand_defines(s, defs))
        return out

    return "\n".join(_pp_file(path)) + "\n"


def _strip_line_comment(line: str) -> str:
    in_str = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\" and i + 1 < len(line):
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif line[i:i+2] == "//":
                return line[:i]
        i += 1
    return line


def _expand_defines(line: str, defs: dict[str, str]) -> str:
    # Expand object-like macros outside string literals
    out = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == '"':
            j = i + 1
            while j < len(line):
                if line[j] == "\\" and j + 1 < len(line):
                    j += 2
                    continue
                if line[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(line[i:j])
            i = j
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < len(line) and (line[j].isalnum() or line[j] == "_"):
                j += 1
            word = line[i:j]
            out.append(defs.get(word, word))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


_TOK_RE = re.compile(
    r"""
    (?P<WS>[ \t\r]+)
  | (?P<NL>\n)
  | (?P<STR>"(?:\\.|[^"\\])*")
  | (?P<HEX>0[xX][0-9a-fA-F]+[uUlL]*)
  | (?P<DEC>[0-9]+[uUlL]*)
  | (?P<ID>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<OP><<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||->|[+\-*/%&|^~!<>?=.,;:()\[\]{}])
    """,
    re.X,
)


def tokenize(src: str) -> list[Token]:
    tokens: list[Token] = []
    line = 1
    pos = 0
    while pos < len(src):
        m = _TOK_RE.match(src, pos)
        if not m:
            raise SyntaxError(f"lexer error at line {line}: {src[pos:pos+20]!r}")
        pos = m.end()
        kind = m.lastgroup
        val = m.group()
        if kind == "WS":
            continue
        if kind == "NL":
            line += 1
            continue
        if kind in ("HEX", "DEC"):
            tokens.append(Token("NUM", val, line))
        elif kind == "ID":
            tokens.append(Token("KW" if val in KEYWORDS else "ID", val, line))
        elif kind == "STR":
            tokens.append(Token("STR", val, line))
        else:
            tokens.append(Token("OP", val, line))
    tokens.append(Token("EOF", "", line))
    return tokens
