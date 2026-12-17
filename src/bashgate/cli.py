"""CLI & Claude Code PreToolUse hook entrypoint for BashGate."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

from bashgate.matcher import (
    RuleSet,
    evaluate_command,
    load_ruleset_from_files,
    normalize_allow_rules,
)


def _default_settings_paths(
    *,
    user_settings: Path | None,
    project_settings: Path | None,
    cwd: Path | None = None,
) -> list[tuple[str, Path]]:
    paths: list[tuple[str, Path]] = []
    u_base = user_settings or (Path.home() / ".claude" / "settings.json")
    paths.append(("user", u_base))
    u_local = u_base.with_name("settings.local.json")
    if u_local != u_base:
        paths.append(("user-local", u_local))

    root = cwd or Path.cwd()
    p_base = project_settings or (root / ".claude" / "settings.json")
    paths.append(("project", p_base))
    p_local = p_base.with_name("settings.local.json")
    if p_local != p_base:
        paths.append(("project-local", p_local))
    return paths


def _append_audit_log(log_path: Path, payload: dict[str, Any]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **payload,
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def _build_hook_response(decision: str, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def cmd_hook(args: argparse.Namespace) -> int:
    raw_in = sys.stdin.read().strip()
    if not raw_in:
        print(json.dumps(_build_hook_response("ask", "BashGate: empty hook stdin (fail-closed)")))
        return 0
    try:
        event = json.loads(raw_in)
    except json.JSONDecodeError as exc:
        print(json.dumps(_build_hook_response("ask", f"BashGate: invalid JSON hook payload ({exc})")))
        return 0

    if not isinstance(event, dict):
        print(json.dumps(_build_hook_response("ask", "BashGate: non-object JSON hook payload (fail-closed)")))
        return 0

    tool_name = event.get("tool_name")
    if isinstance(tool_name, str) and tool_name and tool_name != "Bash":
        # Non-Bash tool -> pass through without opinion
        return 0

    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        print(json.dumps(_build_hook_response("ask", "BashGate: missing string tool_input.command (fail-closed)")))
        return 0

    command = tool_input["command"]
    hook_cwd = Path(event["cwd"]) if isinstance(event.get("cwd"), str) and event["cwd"] else None

    try:
        paths = _default_settings_paths(
            user_settings=Path(args.settings) if args.settings else None,
            project_settings=Path(args.project_settings) if args.project_settings else None,
            cwd=hook_cwd,
        )
        ruleset = load_ruleset_from_files(paths, allow_safe_cd_prefix=not args.no_safe_cd)
        if args.extra_policy:
            extra_path = Path(args.extra_policy)
            if extra_path.is_dir():
                for jf in sorted(extra_path.glob("*.json")):
                    ruleset = ruleset.merge(load_ruleset_from_files([("policy-pack", jf)]))
            else:
                ruleset = ruleset.merge(load_ruleset_from_files([("policy-pack", extra_path)]))

        res = evaluate_command(command, ruleset, strict_syntax=args.strict_syntax)
    except Exception as exc:
        print(json.dumps(_build_hook_response("ask", f"BashGate: policy evaluation error ({exc}) (fail-closed)")))
        return 0

    if args.audit_log:
        try:
            _append_audit_log(
                Path(args.audit_log),
                {
                    "decision": res.decision,
                    "reason": res.reason,
                    "command": command,
                    "segments": [sd.segment.canonical for sd in res.segment_decisions],
                },
            )
        except OSError as exc:
            sys.stderr.write(f"BashGate warning: failed to write audit log ({exc})\n")

    print(json.dumps(_build_hook_response(res.decision, f"BashGate: {res.reason}")))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    paths = _default_settings_paths(
        user_settings=Path(args.settings) if args.settings else None,
        project_settings=Path(args.project_settings) if args.project_settings else None,
    )
    ruleset: RuleSet = load_ruleset_from_files(paths, allow_safe_cd_prefix=not args.no_safe_cd)
    if args.extra_policy:
        ruleset = ruleset.merge(load_ruleset_from_files([("policy-pack", Path(args.extra_policy))]))

    res = evaluate_command(args.command, ruleset, strict_syntax=args.strict_syntax)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(f"Decision : {res.decision.upper()}")
        print(f"Reason   : {res.reason}")
        print(f"Segments : {len(res.segment_decisions)}")
        for idx, sd in enumerate(res.segment_decisions, 1):
            rule_str = sd.matched_rule.raw if sd.matched_rule else "no-match"
            print(f"  {idx}. [{sd.decision.upper():5}] {sd.segment.canonical} ({sd.segment.origin}) -> {rule_str}")
    return {"allow": 0, "deny": 2, "ask": 3}[res.decision]


def cmd_normalize(args: argparse.Namespace) -> int:
    path = Path(args.settings_file)
    data = json.loads(path.read_text(encoding="utf-8"))
    perms = data.setdefault("permissions", {})
    allow_list = list(perms.get("allow") or [])
    new_allow, changes = normalize_allow_rules(allow_list)
    if args.json:
        print(
            json.dumps(
                {
                    "file": str(path),
                    "before_count": len(allow_list),
                    "after_count": len(new_allow),
                    "changes": changes,
                    "normalized_allow": new_allow,
                    "written": bool(args.write),
                },
                indent=2,
            )
        )
    else:
        print(f"Normalized {path}: {len(allow_list)} -> {len(new_allow)} allow rule(s) ({len(changes)} collapsed)")
        for ch in changes:
            print(f"  - {ch['before']}  ==>  {ch['after']}")
    if args.write:
        perms["allow"] = new_allow
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bashgate",
        description="Fail-closed PreToolUse permission-gate & compound-bash policy guard for Claude Code.",
    )
    sub = p.add_subparsers(dest="subcommand", required=True)

    for name, fn, help_text in (
        ("hook", cmd_hook, "Run as a Claude Code PreToolUse stdin/stdout JSON hook."),
        ("check", cmd_check, "Dry-run a Bash command against settings.json rules."),
    ):
        sp = sub.add_parser(name, help=help_text)
        if name == "check":
            sp.add_argument("command", help="Raw shell command string to evaluate.")
            sp.add_argument("--json", action="store_true", help="Emit structured JSON output.")
        else:
            sp.add_argument("--audit-log", help="Optional local JSONL path for decision audit trail.")
        sp.add_argument("--settings", help="Path to user settings.json (default ~/.claude/settings.json).")
        sp.add_argument("--project-settings", help="Path to project .claude/settings.json.")
        sp.add_argument("--policy-pack", dest="extra_policy", help="Optional additional policy JSON rule pack.")
        sp.add_argument("--no-safe-cd", action="store_true", help="Require explicit allow rule for `cd` prefixes.")
        sp.add_argument("--strict-syntax", action="store_true", help="Deny (instead of ask) on malformed shell syntax.")
        sp.set_defaults(func=fn)

    np = sub.add_parser("normalize", help="Collapse verbatim Always-Allow Bash rules into clean wildcards.")
    np.add_argument("settings_file", help="Path to Claude Code settings.json or settings.local.json.")
    np.add_argument("--write", action="store_true", help="Write normalized rules back in-place.")
    np.add_argument("--json", action="store_true", help="Emit JSON summary.")
    np.set_defaults(func=cmd_normalize)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
