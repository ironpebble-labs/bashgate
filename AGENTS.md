# AGENTS.md — BashGate

- **Language:** Pure Python 3.10+ stdlib (zero runtime dependencies).
- **Layout:** `src/bashgate/parser.py` (shell lexer & compound/nested parser), `src/bashgate/matcher.py` (rule precedence engine & normalizer), `src/bashgate/cli.py` (`hook`, `check`, `normalize`).
- **Tests:** Run `pytest -q` before any commit. Every new shell bypass pattern must have a regression test in `tests/test_bashgate.py`.
- **Security Invariant:** Fail closed (`ask` or `deny`) on malformed quotes, deep nesting, or unparseable syntax; `deny` across any scope always overrides `allow`; never auto-broaden dangerous binaries in `normalize_allow_rules`.
