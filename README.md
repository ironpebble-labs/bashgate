# BashGate — Fail-Closed PreToolUse Permission-Gate & Compound-Bash Policy Guard

**Zero-dependency Python CLI & `PreToolUse` hook** that makes `settings.json` Bash permission rules actually hold against compound commands, multiline inputs, reordered flags, subshells, and `cd &&` prefixes.

> Zero network calls. Zero telemetry. Pure Python 3.10+ stdlib. MIT Licensed.

## Why BashGate Exists
Native prefix matchers regularly break on everyday and adversarial shell strings:
- `cd apps/api && git status` prompts for `cd` even when `Bash(git:*)` is allowed.
- `git add . && rm -rf /tmp/prod` or `echo "$(rm -rf /)"` can slip past naive prefix checks.
- `rm -f -r /data` or `git -C repo push --force` bypass literal `rm -rf` / `git push --force` deny strings.
- Clicking **Always Allow** bloats `settings.local.json` with hundreds of one-off verbatim strings.

**BashGate** parses the full command tree (`&&`, `||`, `;`, `|`, newlines, `(...)`, `$(...)`, backticks, `<(...)`, `sudo`, `env`, `xargs`, `bash -c`, `eval`) and enforces strict **fail-closed precedence**:

```text
DENY (any scope, any nested segment) > ASK / malformed syntax / unmatched > ALLOW (every segment matched)
```

## Quick Start
```bash
pip install -e .

# Dry-run any compound command against your settings.json
bashgate check 'cd repo && git add . && git commit -m "fix"' --settings ~/.claude/settings.json

# Collapse verbatim Always-Allow bloat into safe wildcard rules (preview first)
bashgate normalize ~/.claude/settings.local.json
```

### Wire as a Claude Code `PreToolUse` Hook
Add to `~/.claude/settings.json` (or project `.claude/settings.json`):
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "bashgate hook --audit-log ~/.claude/bashgate-audit.jsonl"
          }
        ]
      }
    ]
  }
}
```

## Need Production Rule Packs, 32 Adversarial Bypass Vectors & Settings Doctor?
Upgrade to **BashGate Pro (`$19` one-time, MIT)** at https://ironpebblelabs.com/p/bashgate:
- **5 Hardened Policy Rule Packs:** `strict-enterprise.json`, `ci-safe.json`, `terraform-infra.json`, `node-python-dev.json`, `readonly-audit.json`
- **32 Adversarial Red-Team Bypass Vectors:** Run `python pro/redteam_suite.py` against your own `settings.json` to find deny-rule holes before an agent hits them
- **Settings Doctor (`python pro/doctor.py`):** Detects dangerous wildcards (`Bash(*)`, `Bash(**)`), shadowed rules, cross-scope precedence conflicts (`--project-settings`), and verbatim bloat
- **Drop-In Hook Installer (`python pro/install_hook.py`)** + Cross-Agent `skills/SKILL.md` adapter

## Support & Non-Affiliation
Async support: `support@ironpebblelabs.com` · Storefront: https://ironpebblelabs.com  
Independent MIT-licensed developer tool by IronPebble Labs. Not affiliated with Anthropic.
