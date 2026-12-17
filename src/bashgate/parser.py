"""Recursive shell lexer and compound-command parser for PreToolUse policy evaluation.

Extracts every executable command segment from compound shell strings — including
`&&`, `||`, `;`, `|`, `|&`, `&`, newlines, subshells `(...)`, command substitutions
`$(...)` and backticks, process substitutions `<(...)` / `>(...)`, wrapper binaries
(`env`, `sudo`, `nohup`, `command`, `time`, `xargs`), and nested `bash -c` / `sh -c` /
`eval` payloads. Fails closed (`unsafe_syntax=True`) on unclosed quotes or malformed
nesting so obfuscated shell input is never silently auto-allowed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SHELL_WRAPPERS = frozenset({"env", "command", "nohup", "time", "nice", "builtin"})
PRIVILEGE_WRAPPERS = frozenset({"sudo", "doas"})
SUBSHELL_EXECS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash"})
MAX_RECURSION_DEPTH = 6


@dataclass(frozen=True)
class CommandSegment:
    """Single atomic command extracted from a potentially compound/nested shell string."""

    raw: str
    argv: tuple[str, ...]
    executable: str
    args: tuple[str, ...]
    env_vars: tuple[str, ...] = ()
    wrappers: tuple[str, ...] = ()
    origin: str = "top-level"
    depth: int = 0

    @property
    def canonical(self) -> str:
        parts = [self.executable, *self.args]
        return " ".join(p for p in parts if p)


@dataclass
class ParseResult:
    """Structured parse output with all extracted segments and fail-closed safety flags."""

    raw_command: str
    segments: list[CommandSegment] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unsafe_syntax: bool = False


def expand_short_flags(args: tuple[str, ...] | list[str]) -> set[str]:
    """Expand combined POSIX short flags (e.g., `-rf` -> {'-r', '-f', '-rf'})."""
    flags: set[str] = set()
    for token in args:
        if token == "--":
            break
        if token.startswith("--") and len(token) > 2:
            flags.add(token.split("=", 1)[0])
        elif token.startswith("-") and len(token) > 1 and not token[1].isdigit():
            flags.add(token)
            if len(token) > 2:
                for ch in token[1:]:
                    if ch.isalpha():
                        flags.add(f"-{ch}")
    return flags


def _strip_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def _find_matching_paren(text: str, start_idx: int) -> int:
    """Return index of closing ')' matching text[start_idx] == '(', respecting quotes/escapes."""
    depth = 0
    i = start_idx
    n = len(text)
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and text[i + 1] == "(":
                depth += 1
                i += 2
                continue
            elif ch == ")" and depth > 1:
                depth -= 1
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_embedded_substitutions(
    text: str,
    *,
    depth: int,
    segments: list[CommandSegment],
    warnings: list[str],
) -> bool:
    """Scan a shell fragment for $(...) and `...` command substitutions (outside single quotes)."""
    unsafe = False
    i = 0
    n = len(text)
    in_single = False
    in_double = False

    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue

        # Command substitution $(...) or process substitution <(...) / >(...)
        if ch in ("$", "<", ">") and i + 1 < n and text[i + 1] == "(":
            # Skip arithmetic $(( ... ))
            if ch == "$" and i + 2 < n and text[i + 2] == "(":
                end_arith = text.find("))", i + 3)
                if end_arith == -1:
                    warnings.append("Unclosed arithmetic expansion $((...))")
                    return True
                i = end_arith + 2
                continue
            end_idx = _find_matching_paren(text, i + 1)
            if end_idx == -1:
                warnings.append(f"Unclosed substitution starting with {ch}(")
                return True
            inner = text[i + 2 : end_idx].strip()
            if inner:
                origin = "process-sub" if ch in ("<", ">") else "command-sub"
                sub = _parse_recursive(inner, depth=depth + 1, origin=origin)
                segments.extend(sub.segments)
                warnings.extend(sub.warnings)
                unsafe = unsafe or sub.unsafe_syntax
            i = end_idx + 1
            continue

        # Backtick command substitution `...`
        if ch == "`":
            j = i + 1
            escaped = False
            while j < n:
                if escaped:
                    escaped = False
                elif text[j] == "\\":
                    escaped = True
                elif text[j] == "`":
                    break
                j += 1
            if j >= n:
                warnings.append("Unclosed backtick command substitution")
                return True
            inner = text[i + 1 : j].strip()
            if inner:
                sub = _parse_recursive(inner, depth=depth + 1, origin="backtick-sub")
                segments.extend(sub.segments)
                warnings.extend(sub.warnings)
                unsafe = unsafe or sub.unsafe_syntax
            i = j + 1
            continue

        i += 1

    return unsafe


def _tokenize_pipeline_units(command: str) -> tuple[list[list[str]], list[str], bool]:
    """Split a shell command string into per-command token lists across compound operators."""
    units: list[list[str]] = []
    current_unit: list[str] = []
    buf: list[str] = []
    warnings: list[str] = []
    unsafe = False

    in_single = False
    in_double = False
    has_token = False
    i = 0
    n = len(command)

    def flush_token() -> None:
        nonlocal has_token
        if buf or has_token:
            current_unit.append("".join(buf))
            buf.clear()
            has_token = False

    def flush_unit() -> None:
        flush_token()
        if current_unit:
            units.append(list(current_unit))
            current_unit.clear()

    while i < n:
        ch = command[i]

        # Line continuation `\<newline>` outside single quotes
        if not in_single and ch == "\\" and i + 1 < n and command[i + 1] == "\n":
            i += 2
            continue
        if not in_single and ch == "\\" and i + 2 < n and command[i + 1 : i + 3] == "\r\n":
            i += 3
            continue

        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < n:
                nxt = command[i + 1]
                if nxt in ('"', "\\", "$", "`"):
                    buf.append(nxt)
                else:
                    buf.append("\\")
                    buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        # Outside any quotes
        if ch == "\\" and i + 1 < n:
            buf.append(command[i + 1])
            has_token = True
            i += 2
            continue

        if ch == "'":
            in_single = True
            has_token = True
            i += 1
            continue

        if ch == '"':
            in_double = True
            has_token = True
            i += 1
            continue

        # Shell comment starts only at token boundary
        if ch == "#" and not buf and not has_token:
            while i < n and command[i] != "\n":
                i += 1
            continue

        # Subshell / process / command substitution preserved as opaque token for recursive scan
        if ch in ("$", "<", ">") and i + 1 < n and command[i + 1] == "(":
            if ch == "$" and i + 2 < n and command[i + 2] == "(":
                end_arith = command.find("))", i + 3)
                if end_arith == -1:
                    warnings.append("Unclosed $((...)) expansion")
                    unsafe = True
                    break
                buf.append(command[i : end_arith + 2])
                has_token = True
                i = end_arith + 2
                continue
            end_idx = _find_matching_paren(command, i + 1)
            if end_idx == -1:
                warnings.append(f"Unclosed {ch}(...) substitution")
                unsafe = True
                break
            buf.append(command[i : end_idx + 1])
            has_token = True
            i = end_idx + 1
            continue

        # Standalone subshell group `(cmd1 && cmd2)` -> split into inner unit
        if ch == "(" and not buf and not has_token:
            end_idx = _find_matching_paren(command, i)
            if end_idx == -1:
                warnings.append("Unclosed subshell '('")
                unsafe = True
                break
            inner = command[i + 1 : end_idx].strip()
            flush_unit()
            if inner:
                current_unit.append("__SUBSHELL__")
                current_unit.append(inner)
                flush_unit()
            i = end_idx + 1
            continue

        # Backtick substitution preserved for recursive scan
        if ch == "`":
            j = i + 1
            escaped = False
            while j < n:
                if escaped:
                    escaped = False
                elif command[j] == "\\":
                    escaped = True
                elif command[j] == "`":
                    break
                j += 1
            if j >= n:
                warnings.append("Unclosed backtick substitution")
                unsafe = True
                break
            buf.append(command[i : j + 1])
            has_token = True
            i = j + 1
            continue

        # Compound command delimiters: &&, ||, |&, ;, |, &, newline
        if command[i : i + 2] in ("&&", "||", "|&"):
            flush_unit()
            i += 2
            continue
        if ch in (";", "|", "\n"):
            flush_unit()
            i += 1
            continue
        if ch == "&":
            # Keep fd redirection like 2>&1 or >&2 intact
            prev_char = buf[-1] if buf else ""
            if prev_char in (">", "<"):
                buf.append(ch)
                has_token = True
                i += 1
                continue
            flush_unit()
            i += 1
            continue

        if ch in (" ", "\t", "\r"):
            flush_token()
            i += 1
            continue

        buf.append(ch)
        has_token = True
        i += 1

    if in_single or in_double:
        warnings.append("Unclosed quote in shell command")
        unsafe = True

    flush_unit()
    return units, warnings, unsafe


def _strip_redirections(tokens: list[str]) -> list[str]:
    """Strip I/O redirections (e.g. `2>&1`, `> out.txt`) while keeping executable argv clean."""
    cleaned: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in (">", ">>", "<", "2>", "2>>", "&>", "&>>", "1>", "1>>"):
            skip_next = True
            continue
        if re.match(r"^[0-9]*(&?>|<|>>|>&[0-9]+)", tok):
            continue
        cleaned.append(tok)
    return cleaned


def _normalize_unit(
    unit: list[str],
    *,
    depth: int,
    origin: str,
) -> tuple[list[CommandSegment], list[str], bool]:
    """Unwrap env assignments, wrappers, subshells, and `bash -c`/`eval`/`xargs` invocations."""
    segments: list[CommandSegment] = []
    warnings: list[str] = []
    unsafe = False

    if not unit:
        return segments, warnings, unsafe

    if unit[0] == "__SUBSHELL__" and len(unit) >= 2:
        sub = _parse_recursive(unit[1], depth=depth + 1, origin="subshell")
        return sub.segments, sub.warnings, sub.unsafe_syntax

    # Strip brace-group keywords (`{`, `}`, `!`)
    tokens = list(unit)
    while tokens and tokens[0] in ("{", "!", "then", "do", "else", "elif"):
        tokens.pop(0)
    while tokens and tokens[-1] in ("}", "fi", "done"):
        tokens.pop()

    # Check for heredoc redirection `<<EOF` — flag as warning so unverified heredocs aren't blindly allowed
    for tok in tokens:
        if tok.startswith("<<") and tok != "<<<":
            warnings.append(f"Heredoc detected ({tok}); requires explicit review")

    tokens = _strip_redirections(tokens)
    if not tokens:
        return segments, warnings, unsafe

    env_vars: list[str] = []
    wrappers: list[str] = []

    while tokens:
        head = tokens[0]
        if ENV_ASSIGN_RE.match(head):
            env_vars.append(head)
            tokens.pop(0)
            continue
        base = head.rsplit("/", 1)[-1]
        if base in SHELL_WRAPPERS:
            wrappers.append(base)
            tokens.pop(0)
            # Skip wrapper flags (e.g. `env -i FOO=bar cmd`, `nice -n 10 cmd`)
            while tokens and (tokens[0].startswith("-") or ENV_ASSIGN_RE.match(tokens[0])):
                if ENV_ASSIGN_RE.match(tokens[0]):
                    env_vars.append(tokens.pop(0))
                else:
                    flag = tokens.pop(0)
                    if flag in ("-u", "-C", "-n", "-S") and tokens:
                        tokens.pop(0)
            continue
        if base == "timeout":
            wrappers.append("timeout")
            tokens.pop(0)
            while tokens and tokens[0].startswith("-"):
                flag = tokens.pop(0)
                if flag in ("-s", "-k") and tokens:
                    tokens.pop(0)
            if tokens and re.match(r"^[0-9]+(\.[0-9]+)?[smhd]?$", tokens[0]):
                tokens.pop(0)
            continue
        break

    if not tokens:
        return segments, warnings, unsafe

    executable = tokens[0]
    exec_base = executable.rsplit("/", 1)[-1]
    args = tuple(tokens[1:])
    raw = " ".join(tokens)

    # Record primary segment (keep sudo/doas visible as executable AND unwrap inner command!)
    segments.append(
        CommandSegment(
            raw=raw,
            argv=tuple(tokens),
            executable=exec_base,
            args=args,
            env_vars=tuple(env_vars),
            wrappers=tuple(wrappers),
            origin=origin,
            depth=depth,
        )
    )

    # Unwrap `sudo ... <inner_cmd>` so deny rules on `<inner_cmd>` ALSO fire!
    if exec_base in PRIVILEGE_WRAPPERS:
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-"):
            if tokens[idx] in ("-u", "-g", "-C", "-h", "-p") and idx + 1 < len(tokens):
                idx += 2
            else:
                idx += 1
        if idx < len(tokens):
            inner_cmd = " ".join(tokens[idx:])
            sub = _parse_recursive(inner_cmd, depth=depth + 1, origin=f"{exec_base}-inner")
            segments.extend(sub.segments)
            warnings.extend(sub.warnings)
            unsafe = unsafe or sub.unsafe_syntax

    # Unwrap `bash -c "..."` / `sh -lc "..."`
    if exec_base in SUBSHELL_EXECS:
        for idx, tok in enumerate(args):
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                if idx + 1 < len(args):
                    nested_payload = _strip_quotes(args[idx + 1])
                    sub = _parse_recursive(nested_payload, depth=depth + 1, origin=f"{exec_base}-c")
                    segments.extend(sub.segments)
                    warnings.extend(sub.warnings)
                    unsafe = unsafe or sub.unsafe_syntax
                break

    # Unwrap `eval "..."`
    if exec_base == "eval" and args:
        nested_payload = " ".join(_strip_quotes(a) for a in args)
        sub = _parse_recursive(nested_payload, depth=depth + 1, origin="eval")
        segments.extend(sub.segments)
        warnings.extend(sub.warnings)
        unsafe = unsafe or sub.unsafe_syntax

    # Unwrap `xargs <cmd ...>`
    if exec_base == "xargs" and args:
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            if args[idx] in ("-I", "-n", "-L", "-P", "-d", "-E", "-s") and idx + 1 < len(args):
                idx += 2
            else:
                idx += 1
        if idx < len(args):
            nested_payload = " ".join(args[idx:])
            sub = _parse_recursive(nested_payload, depth=depth + 1, origin="xargs")
            segments.extend(sub.segments)
            warnings.extend(sub.warnings)
            unsafe = unsafe or sub.unsafe_syntax

    return segments, warnings, unsafe


def _parse_recursive(command: str, *, depth: int, origin: str) -> ParseResult:
    res = ParseResult(raw_command=command)
    if depth > MAX_RECURSION_DEPTH:
        res.warnings.append(f"Shell nesting depth exceeded {MAX_RECURSION_DEPTH}")
        res.unsafe_syntax = True
        return res

    stripped = command.strip()
    if not stripped:
        return res

    # 1. Extract any embedded $(...), `...`, <(...), >(...) substitutions first
    sub_unsafe = _extract_embedded_substitutions(
        stripped,
        depth=depth,
        segments=res.segments,
        warnings=res.warnings,
    )
    res.unsafe_syntax = res.unsafe_syntax or sub_unsafe

    # 2. Split top-level compound operators & normalize each command segment
    units, tok_warnings, tok_unsafe = _tokenize_pipeline_units(stripped)
    res.warnings.extend(tok_warnings)
    res.unsafe_syntax = res.unsafe_syntax or tok_unsafe

    top_segments: list[CommandSegment] = []
    for unit in units:
        segs, u_warn, u_unsafe = _normalize_unit(unit, depth=depth, origin=origin)
        top_segments.extend(segs)
        res.warnings.extend(u_warn)
        res.unsafe_syntax = res.unsafe_syntax or u_unsafe

    # Place top-level segments before embedded substitutions so display order is intuitive
    res.segments = top_segments + res.segments
    return res


def parse_shell_command(command: str) -> ParseResult:
    """Parse any single, compound, multiline, or nested shell command into atomic CommandSegments."""
    return _parse_recursive(command, depth=0, origin="top-level")
