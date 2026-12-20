"""Small Terraform HCL tokenizer, block parser and attribute helpers."""

from __future__ import annotations

import json

from .models import Attribute, Block, TfError, Token

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
_IDENT_EXTRA = "_-"


def _read_heredoc(text: str, start: int, line: int, label: str) -> tuple[Token, int, int]:
    """Read a ``<<MARKER`` or ``<<-MARKER`` heredoc starting at ``text[start]``."""
    start_line = line
    pos = start + 2
    strip = False
    if pos < len(text) and text[pos] == "-":
        strip = True
        pos += 1
    marker_start = pos
    while pos < len(text) and (text[pos].isalnum() or text[pos] in _IDENT_EXTRA):
        pos += 1
    marker = text[marker_start:pos]
    if not marker:
        raise TfError(f"{label}:{start_line}: invalid heredoc marker")
    while pos < len(text) and text[pos] in " \t\r":
        pos += 1
    if pos >= len(text) or text[pos] != "\n":
        raise TfError(f"{label}:{start_line}: heredoc marker must end the line")
    pos += 1
    line += 1
    body_lines: list[str] = []
    while True:
        if pos >= len(text):
            raise TfError(f"{label}:{start_line}: unterminated heredoc {marker}")
        newline = text.find("\n", pos)
        if newline == -1:
            raw_line = text[pos:]
            next_pos = len(text)
        else:
            raw_line = text[pos:newline]
            next_pos = newline + 1
        if raw_line.strip() == marker:
            if newline != -1:
                line += 1
            pos = next_pos
            break
        body_lines.append(raw_line)
        if newline != -1:
            line += 1
        pos = next_pos
    if strip:
        indents = [len(item) - len(item.lstrip()) for item in body_lines if item.strip()]
        cut = min(indents) if indents else 0
        body_lines = [item[cut:] if len(item) >= cut else item for item in body_lines]
    body = "\n".join(body_lines)
    if body_lines:
        body += "\n"
    return Token("HEREDOC", body, start_line), pos, line


def tokenize(text: str, label: str = "<input>") -> list[Token]:
    """Turn Terraform HCL source into tokens. Raises TfError on lexical errors."""
    tokens: list[Token] = []
    i = 0
    line = 1
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            tokens.append(Token("NEWLINE", "\n", line))
            line += 1
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n:
            if text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if text[i + 1] == "*":
                end = text.find("*/", i + 2)
                if end == -1:
                    raise TfError(f"{label}:{line}: unterminated block comment")
                line += text.count("\n", i, end + 2)
                i = end + 2
                continue
        if c == '"':
            start_line = line
            i += 1
            buf: list[str] = []
            while True:
                if i >= n:
                    raise TfError(f"{label}:{start_line}: unterminated string")
                ch = text[i]
                if ch == "\\":
                    if i + 1 >= n:
                        raise TfError(f"{label}:{start_line}: unterminated string")
                    nxt = text[i + 1]
                    buf.append(_ESCAPES.get(nxt, "\\" + nxt))
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                if ch == "\n":
                    line += 1
                buf.append(ch)
                i += 1
            tokens.append(Token("STRING", "".join(buf), start_line))
            continue
        if c == "<" and i + 1 < n and text[i + 1] == "<":
            tok, i, line = _read_heredoc(text, i, line, label)
            tokens.append(tok)
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in _IDENT_EXTRA):
                j += 1
            tokens.append(Token("IDENT", text[i:j], line))
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < n and (
                text[j].isdigit()
                or (text[j] == "." and j + 1 < n and text[j + 1].isdigit())
            ):
                j += 1
            tokens.append(Token("NUMBER", text[i:j], line))
            i = j
            continue
        tokens.append(Token("SYMBOL", c, line))
        i += 1
    tokens.append(Token("NEWLINE", "\n", line))
    return tokens


def _token_text(tok: Token) -> str:
    if tok.kind == "STRING":
        return json.dumps(tok.value)
    return tok.value


class _Parser:
    def __init__(self, tokens: list[Token], label: str):
        self.tokens = tokens
        self.label = label
        self.pos = 0

    def peek(self, offset: int = 0) -> Token | None:
        index = self.pos + offset
        return self.tokens[index] if index < len(self.tokens) else None

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def skip_newlines(self) -> None:
        while True:
            tok = self.peek()
            if tok is not None and tok.kind == "NEWLINE":
                self.pos += 1
            else:
                return

    def error(self, message: str, tok: Token | None = None) -> None:
        if tok is None:
            tok = self.peek()
        if tok is not None:
            line = tok.line
        elif self.tokens:
            line = self.tokens[-1].line
        else:
            line = 1
        raise TfError(f"{self.label}:{line}: {message}")

    def parse_file(self) -> tuple[Block, ...]:
        _, blocks = self.parse_body(top=True, open_tok=None)
        return tuple(blocks)

    def parse_body(
        self, top: bool, open_tok: Token | None
    ) -> tuple[dict[str, Attribute], list[Block]]:
        attributes: dict[str, Attribute] = {}
        blocks: list[Block] = []
        while True:
            self.skip_newlines()
            tok = self.peek()
            if tok is None:
                if not top:
                    self.error("unclosed block; expected '}'", open_tok)
                break
            if tok.kind == "SYMBOL" and tok.value == "}":
                if top:
                    self.error("unexpected '}'", tok)
                self.advance()
                break
            if tok.kind != "IDENT":
                self.error(f"expected an identifier, found {tok.value!r}", tok)
            name_tok = self.advance()
            nxt = self.peek()
            if nxt is not None and nxt.kind == "SYMBOL" and nxt.value == "=":
                self.advance()
                attr = self.parse_attribute(name_tok)
                if not top:
                    attributes[attr.name] = attr
                continue
            labels: list[str] = []
            while True:
                header_tok = self.peek()
                if header_tok is None or header_tok.kind == "NEWLINE":
                    self.error(
                        f"unexpected end of line in header of {name_tok.value!r}",
                        name_tok,
                    )
                if header_tok.kind == "SYMBOL" and header_tok.value == "{":
                    break
                if header_tok.kind in ("STRING", "IDENT"):
                    labels.append(header_tok.value)
                    self.advance()
                    continue
                self.error(
                    f"expected '{{' or a label after {name_tok.value!r}, "
                    f"found {header_tok.value!r}",
                    header_tok,
                )
            open_brace = self.advance()
            child_attributes, children = self.parse_body(top=False, open_tok=open_brace)
            blocks.append(
                Block(
                    kind=name_tok.value,
                    labels=tuple(labels),
                    attributes=child_attributes,
                    blocks=tuple(children),
                    line=name_tok.line,
                )
            )
        return attributes, blocks

    def parse_attribute(self, name_tok: Token) -> Attribute:
        tokens: list[Token] = []
        depth = 0
        while True:
            tok = self.peek()
            if tok is None:
                if depth > 0:
                    self.error(
                        f"unclosed expression for attribute {name_tok.value!r}",
                        name_tok,
                    )
                break
            if tok.kind == "NEWLINE":
                self.advance()
                if depth == 0:
                    break
                continue
            if tok.kind == "SYMBOL":
                if tok.value in "}])":
                    if depth == 0:
                        if tok.value == "}":
                            break
                        self.error(
                            f"unexpected {tok.value!r} in value of "
                            f"{name_tok.value!r}",
                            tok,
                        )
                    depth -= 1
                    tokens.append(self.advance())
                    continue
                if tok.value in "{[(":
                    depth += 1
                    tokens.append(self.advance())
                    continue
            tokens.append(self.advance())
        if not tokens:
            self.error(f"missing value for attribute {name_tok.value!r}", name_tok)
        raw = " ".join(_token_text(t) for t in tokens if t.kind != "NEWLINE")
        return Attribute(name=name_tok.value, tokens=tuple(tokens), raw=raw, line=name_tok.line)


def parse_hcl(text: str, label: str = "<input>") -> tuple[Block, ...]:
    """Parse Terraform HCL text into top-level blocks."""
    tokens = tokenize(text, label)
    return _Parser(tokens, label).parse_file()


def attr_string(attr: Attribute) -> str | None:
    """Return the value when the expression is a single string or heredoc."""
    toks = attr.tokens
    if len(toks) == 1 and toks[0].kind in ("STRING", "HEREDOC"):
        return toks[0].value
    return None


def attr_bool(attr: Attribute) -> bool | None:
    """Return True/False for a literal ``true``/``false`` expression, else None."""
    toks = attr.tokens
    if len(toks) == 1 and toks[0].kind == "IDENT" and toks[0].value in ("true", "false"):
        return toks[0].value == "true"
    return None


def attr_number(attr: Attribute) -> int | float | None:
    """Return an int/float for a literal number (optionally negative), else None."""
    toks = attr.tokens
    sign = 1
    if (
        len(toks) == 2
        and toks[0].kind == "SYMBOL"
        and toks[0].value == "-"
        and toks[1].kind == "NUMBER"
    ):
        sign = -1
        toks = toks[1:]
    if len(toks) != 1 or toks[0].kind != "NUMBER":
        return None
    raw = toks[0].value
    try:
        value: int | float = float(raw) if "." in raw else int(raw)
    except ValueError:
        return None
    return sign * value


def attr_string_list(attr: Attribute) -> list[str] | None:
    """Return a list of literal strings for ``[ "a", "b" ]``, else None."""
    toks = attr.tokens
    if len(toks) < 2:
        return None
    if not (
        toks[0].kind == "SYMBOL"
        and toks[0].value == "["
        and toks[-1].kind == "SYMBOL"
        and toks[-1].value == "]"
    ):
        return None
    items: list[str] = []
    for tok in toks[1:-1]:
        if tok.kind == "SYMBOL" and tok.value == ",":
            continue
        if tok.kind == "STRING":
            items.append(tok.value)
            continue
        return None
    return items


def literal_string(attr: Attribute) -> str | None:
    """Return the plain string value (STRING or HEREDOC), else None."""
    toks = attr.tokens
    if len(toks) == 1 and toks[0].kind in ("STRING", "HEREDOC"):
        return toks[0].value
    return None
