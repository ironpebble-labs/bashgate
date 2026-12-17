"""Deterministic PreToolUse permission-gate matcher and rule normalizer.

Reads Claude Code `settings.json` / `settings.local.json` (`permissions.allow`,
`permissions.deny`, `permissions.ask`) across user and project scopes, evaluates EVERY
sub-command parsed from compound/nested Bash strings, and enforces fail-closed precedence:

    deny (any scope, any segment) > ask / unsafe syntax / unmatched > allow (all segments)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
from pathlib import Path
import re
from typing import Any, Literal

from bashgate.parser import CommandSegment, ParseResult, expand_short_flags, parse_shell_command

Decision = Literal["allow", "deny", "ask"]

BASH_RULE_RE = re.compile(r"^Bash\((.*)\)$", re.DOTALL)

# Binaries that `normalize` must NEVER auto-broaden into wide `Bash(<bin>:*)` allow rules
UNSAFE_TO_BROADEN = frozenset(
    {
        "rm",
        "sudo",
        "doas",
        "su",
        "bash",
        "sh",
        "zsh",
        "dash",
        "eval",
        "exec",
        "curl",
        "wget",
        "nc",
        "ncat",
        "chmod",
        "chown",
        "dd",
        "mkfs",
        "fdisk",
        "kill",
        "pkill",
        "killall",
        "shutdown",
        "reboot",
        "ssh",
        "scp",
        "rsync",
        "docker",
        "kubectl",
        "terraform",
        "python",
        "python3",
        "node",
        "ruby",
        "perl",
        "find",
        "awk",
        "tar",
        "make",
    }
)

# Multi-token subcommand families normalized to `<bin> <subcmd>:*` (e.g. `git commit:*`)
TWO_TOKEN_SUBCOMMANDS = frozenset(
    {
        "git",
        "npm",
        "npx",
        "pnpm",
        "yarn",
        "uv",
        "pip",
        "cargo",
        "go",
        "gh",
        "brew",
        "poetry",
    }
)

# Read-only / safe navigation command allowed as a compound prefix when all subsequent
# commands are allowed (fixes Claude Code #28240: `cd /repo && git status`)
SAFE_PREFIX_BINARIES = frozenset({"cd", "pwd", "true"})


@dataclass(frozen=True)
class PolicyRule:
    raw: str
    pattern: str
    effect: Decision
    scope: str = "user"


@dataclass
class RuleSet:
    allow: list[PolicyRule] = field(default_factory=list)
    deny: list[PolicyRule] = field(default_factory=list)
    ask: list[PolicyRule] = field(default_factory=list)
    allow_safe_cd_prefix: bool = True

    def merge(self, other: "RuleSet") -> "RuleSet":
        return RuleSet(
            allow=[*self.allow, *other.allow],
            deny=[*self.deny, *other.deny],
            ask=[*self.ask, *other.ask],
            allow_safe_cd_prefix=self.allow_safe_cd_prefix and other.allow_safe_cd_prefix,
        )


@dataclass(frozen=True)
class SegmentDecision:
    segment: CommandSegment
    decision: Decision
    matched_rule: PolicyRule | None
    reason: str


@dataclass
class EvaluationResult:
    command: str
    decision: Decision
    reason: str
    parsed: ParseResult
    segment_decisions: list[SegmentDecision] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "decision": self.decision,
            "reason": self.reason,
            "unsafe_syntax": self.parsed.unsafe_syntax,
            "warnings": list(self.parsed.warnings),
            "segments": [
                {
                    "executable": sd.segment.executable,
                    "canonical": sd.segment.canonical,
                    "origin": sd.segment.origin,
                    "depth": sd.segment.depth,
                    "decision": sd.decision,
                    "matched_rule": sd.matched_rule.raw if sd.matched_rule else None,
                    "scope": sd.matched_rule.scope if sd.matched_rule else None,
                    "reason": sd.reason,
                }
                for sd in self.segment_decisions
            ],
        }


def parse_bash_rule(raw_rule: str, *, effect: Decision, scope: str = "user") -> PolicyRule | None:
    """Parse a Claude Code permission entry like `Bash(git:*)` or `Bash(rm -rf *)`."""
    text = raw_rule.strip()
    if text == "Bash":
        return PolicyRule(raw=text, pattern="*", effect=effect, scope=scope)
    m = BASH_RULE_RE.match(text)
    if not m:
        return None
    inner = m.group(1).strip()
    if not inner:
        return None
    return PolicyRule(raw=text, pattern=inner, effect=effect, scope=scope)


def ruleset_from_settings_dict(
    data: dict[str, Any],
    *,
    scope: str = "user",
    allow_safe_cd_prefix: bool = True,
) -> RuleSet:
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else data
    rs = RuleSet(allow_safe_cd_prefix=allow_safe_cd_prefix)
    for key, target, eff in (
        ("allow", rs.allow, "allow"),
        ("deny", rs.deny, "deny"),
        ("ask", rs.ask, "ask"),
    ):
        entries = perms.get(key) if isinstance(perms, dict) else None
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, str):
                continue
            rule = parse_bash_rule(entry, effect=eff, scope=scope)
            if rule is not None:
                target.append(rule)
    return rs


def load_ruleset_from_files(
    paths: list[tuple[str, Path]],
    *,
    allow_safe_cd_prefix: bool = True,
) -> RuleSet:
    """Load and merge settings.json files in scope order (deny always wins across scopes)."""
    combined = RuleSet(allow_safe_cd_prefix=allow_safe_cd_prefix)
    for scope, path in paths:
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            combined = combined.merge(
                ruleset_from_settings_dict(data, scope=scope, allow_safe_cd_prefix=allow_safe_cd_prefix)
            )
    return combined


def _strip_git_global_options(argv: tuple[str, ...]) -> tuple[str, ...]:
    """Normalize `git -C /path --no-pager push --force` -> `git push --force` for matching."""
    if not argv or argv[0] != "git":
        return argv
    out = ["git"]
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") and i + 1 < len(argv):
            i += 2
            continue
        if tok.startswith(("--git-dir=", "--work-tree=", "--namespace=")):
            i += 1
            continue
        if tok in ("--no-pager", "--paginate", "--bare", "--no-replace-objects"):
            i += 1
            continue
        out.extend(argv[i:])
        break
    return tuple(out)


def _match_flag_aware(pattern_tokens: list[str], cmd_argv: tuple[str, ...]) -> bool:
    """Match rule tokens against argv even when flags are reordered or combined (`-f -r` == `-rf`)."""
    if not pattern_tokens or not cmd_argv:
        return False
    if pattern_tokens[0] != cmd_argv[0]:
        return False

    cmd_flags = expand_short_flags(cmd_argv[1:])
    cmd_positionals = [a for a in cmd_argv[1:] if not a.startswith("-")]

    req_flags: set[str] = set()
    req_positionals: list[str] = []
    for tok in pattern_tokens[1:]:
        if tok == "*":
            continue
        if tok.startswith("-"):
            req_flags.update(expand_short_flags([tok]))
        else:
            req_positionals.append(tok)

    # All required short/long flags in the rule must appear in the command (any order!)
    single_req = {f for f in req_flags if len(f) == 2 or f.startswith("--")}
    if not single_req.issubset(cmd_flags):
        return False

    # Required positional tokens (e.g. `push`, `reset`, `destroy`) must appear in order
    pos_idx = 0
    for rp in req_positionals:
        found = False
        while pos_idx < len(cmd_positionals):
            if fnmatch.fnmatchcase(cmd_positionals[pos_idx], rp):
                found = True
                pos_idx += 1
                break
            pos_idx += 1
        if not found:
            return False
    return True


def rule_matches_segment(rule: PolicyRule, segment: CommandSegment) -> bool:
    """Return True if a Claude Code Bash(...) rule matches an extracted CommandSegment."""
    pat = rule.pattern.strip()
    if pat in ("*", ":*"):
        return True

    argv = _strip_git_global_options((segment.executable, *segment.args))
    canonical = " ".join(argv)
    raw_canonical = segment.canonical

    # 1. Claude Code prefix syntax: `git:*`, `git status:*`, `npm run test:*`
    if pat.endswith(":*"):
        prefix = pat[:-2].strip()
        if not prefix:
            return True
        for candidate in (canonical, raw_canonical):
            if candidate == prefix or candidate.startswith(prefix + " "):
                return True
        # Flag-order-aware matching for multi-token rules (e.g. `rm -rf:*` matching `rm -f -r /tmp`)
        prefix_tokens = prefix.split()
        if len(prefix_tokens) >= 2 and any(t.startswith("-") for t in prefix_tokens[1:]):
            if _match_flag_aware(prefix_tokens, argv):
                return True
        return False

    # 2. Trailing wildcard glob syntax: `git push *`, `rm -rf *`
    if "*" in pat or "?" in pat:
        for candidate in (canonical, raw_canonical):
            if fnmatch.fnmatchcase(candidate, pat):
                return True
            # Also treat `cmd *` as matching bare `cmd` when pattern ends with ` *`
            if pat.endswith(" *") and candidate == pat[:-2].strip():
                return True
        pat_tokens = pat.split()
        if len(pat_tokens) >= 2 and any(t.startswith("-") for t in pat_tokens[1:]):
            if _match_flag_aware(pat_tokens, argv):
                return True
        return False

    # 3. Exact match (with git global option normalization + flag-order awareness on deny rules)
    if canonical == pat or raw_canonical == pat:
        return True
    if rule.effect in ("deny", "ask"):
        pat_tokens = pat.split()
        if len(pat_tokens) >= 2 and any(t.startswith("-") for t in pat_tokens[1:]):
            if _match_flag_aware(pat_tokens, argv):
                return True
    return False


def _is_safe_cd_prefix(segment: CommandSegment) -> bool:
    """Allow `cd <path>` when it has no command substitution or suspicious control chars."""
    if segment.executable not in SAFE_PREFIX_BINARIES:
        return False
    if segment.executable != "cd":
        return True
    if len(segment.args) > 1:
        return False
    if segment.args:
        target = segment.args[0]
        if "$(" in target or "`" in target or "\n" in target:
            return False
    return True


def evaluate_command(
    command: str,
    ruleset: RuleSet,
    *,
    strict_syntax: bool = False,
) -> EvaluationResult:
    """Evaluate a raw Bash command string against a merged RuleSet with fail-closed precedence."""
    parsed = parse_shell_command(command)

    if parsed.unsafe_syntax:
        decision: Decision = "deny" if strict_syntax else "ask"
        reason = "Malformed or unclosed shell syntax (fail-closed): " + "; ".join(parsed.warnings or ["syntax error"])
        return EvaluationResult(command=command, decision=decision, reason=reason, parsed=parsed)

    if not parsed.segments:
        return EvaluationResult(
            command=command,
            decision="ask",
            reason="Empty or unparseable Bash command (fail-closed)",
            parsed=parsed,
        )

    seg_decisions: list[SegmentDecision] = []
    has_non_cd_segment = any(s.executable != "cd" for s in parsed.segments)

    for seg in parsed.segments:
        # 1. DENY always wins (checked across all scopes first)
        deny_hit = next((r for r in ruleset.deny if rule_matches_segment(r, seg)), None)
        if deny_hit is not None:
            seg_decisions.append(
                SegmentDecision(
                    segment=seg,
                    decision="deny",
                    matched_rule=deny_hit,
                    reason=f"Blocked by {deny_hit.scope} deny rule `{deny_hit.raw}` on `{seg.canonical}` ({seg.origin})",
                )
            )
            continue

        # 2. ASK overrides ALLOW
        ask_hit = next((r for r in ruleset.ask if rule_matches_segment(r, seg)), None)
        if ask_hit is not None:
            seg_decisions.append(
                SegmentDecision(
                    segment=seg,
                    decision="ask",
                    matched_rule=ask_hit,
                    reason=f"Confirmation required by {ask_hit.scope} ask rule `{ask_hit.raw}` on `{seg.canonical}`",
                )
            )
            continue

        # 3. ALLOW rule match
        allow_hit = next((r for r in ruleset.allow if rule_matches_segment(r, seg)), None)
        if allow_hit is not None:
            seg_decisions.append(
                SegmentDecision(
                    segment=seg,
                    decision="allow",
                    matched_rule=allow_hit,
                    reason=f"Allowed by {allow_hit.scope} allow rule `{allow_hit.raw}`",
                )
            )
            continue

        # 4. Safe `cd <dir> && <allowed_cmd>` prefix handling (fixes Claude Code #28240)
        if ruleset.allow_safe_cd_prefix and has_non_cd_segment and _is_safe_cd_prefix(seg):
            seg_decisions.append(
                SegmentDecision(
                    segment=seg,
                    decision="allow",
                    matched_rule=None,
                    reason=f"Safe directory prefix `{seg.canonical}` permitted alongside allowed commands",
                )
            )
            continue

        # 5. Unmatched segment -> fail-closed ASK
        seg_decisions.append(
            SegmentDecision(
                segment=seg,
                decision="ask",
                matched_rule=None,
                reason=f"No allow rule matched `{seg.canonical}` ({seg.origin})",
            )
        )

    # Aggregate decision: DENY > ASK (or heredoc warning) > ALLOW
    denied = [sd for sd in seg_decisions if sd.decision == "deny"]
    if denied:
        return EvaluationResult(
            command=command,
            decision="deny",
            reason=denied[0].reason,
            parsed=parsed,
            segment_decisions=seg_decisions,
        )

    if parsed.warnings:
        return EvaluationResult(
            command=command,
            decision="ask",
            reason="Shell syntax warning requires confirmation: " + "; ".join(parsed.warnings),
            parsed=parsed,
            segment_decisions=seg_decisions,
        )

    asked = [sd for sd in seg_decisions if sd.decision == "ask"]
    if asked:
        return EvaluationResult(
            command=command,
            decision="ask",
            reason=asked[0].reason,
            parsed=parsed,
            segment_decisions=seg_decisions,
        )

    return EvaluationResult(
        command=command,
        decision="allow",
        reason=f"All {len(seg_decisions)} parsed shell segment(s) matched allow policy",
        parsed=parsed,
        segment_decisions=seg_decisions,
    )


def normalize_allow_rules(allow_entries: list[str]) -> tuple[list[str], list[dict[str, str]]]:
    """Collapse noisy verbatim `Always Allow` Bash entries into clean, safe wildcard rules.

    Non-Bash entries and unsafe-to-broaden binaries (rm, sudo, curl, bash, etc.) are
    preserved untouched so normalization never weakens security boundaries.
    """
    normalized: list[str] = []
    seen: set[str] = set()
    changes: list[dict[str, str]] = []

    for raw in allow_entries:
        rule = parse_bash_rule(raw, effect="allow")
        if rule is None:
            if raw not in seen:
                normalized.append(raw)
                seen.add(raw)
            continue

        pat = rule.pattern
        # Already a wildcard rule
        if pat.endswith(":*") or "*" in pat:
            if rule.raw not in seen:
                normalized.append(rule.raw)
                seen.add(rule.raw)
            continue

        parsed = parse_shell_command(pat)
        # Skip unsafe syntax or multi-command entries (except `cd <dir> && <single_cmd>`)
        usable = [s for s in parsed.segments if s.executable != "cd"]
        if parsed.unsafe_syntax or len(usable) != 1:
            if rule.raw not in seen:
                normalized.append(rule.raw)
                seen.add(rule.raw)
            continue

        seg = usable[0]
        if seg.executable in UNSAFE_TO_BROADEN:
            if rule.raw not in seen:
                normalized.append(rule.raw)
                seen.add(rule.raw)
            continue

        if seg.executable in TWO_TOKEN_SUBCOMMANDS and seg.args and not seg.args[0].startswith("-"):
            new_rule = f"Bash({seg.executable} {seg.args[0]}:*)"
        else:
            new_rule = f"Bash({seg.executable}:*)"

        if new_rule != rule.raw:
            changes.append({"before": rule.raw, "after": new_rule})
        if new_rule not in seen:
            normalized.append(new_rule)
            seen.add(new_rule)

    return normalized, changes
