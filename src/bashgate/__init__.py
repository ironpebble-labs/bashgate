"""BashGate — Fail-closed PreToolUse permission-gate & compound-bash policy guard CLI."""

from bashgate.matcher import (
    EvaluationResult,
    PolicyRule,
    RuleSet,
    SegmentDecision,
    evaluate_command,
    load_ruleset_from_files,
    normalize_allow_rules,
)
from bashgate.parser import CommandSegment, ParseResult, parse_shell_command

__all__ = [
    "CommandSegment",
    "EvaluationResult",
    "ParseResult",
    "PolicyRule",
    "RuleSet",
    "SegmentDecision",
    "evaluate_command",
    "load_ruleset_from_files",
    "normalize_allow_rules",
    "parse_shell_command",
]
__version__ = "1.0.0"
