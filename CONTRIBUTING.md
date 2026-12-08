# Contributing

Thanks for helping make AI-built apps safer.

## Ways to help

- **Add a scanner check:** a new rule in `skills/ship-safe/scripts/quick_scan.py`
- **Reduce false positives:** if the scanner flagged safe code, open an issue with a minimal example
- **Add a stack:** reference notes and checks for an auth provider or database we don't cover yet
- **Improve the explanations** in `skills/ship-safe/references/`

## Adding a scanner check

1. Add the rule to `LINE_RULES` (or a dedicated check function) with an ID, severity, title, pattern and fix.
2. Plant an example in `examples/vulnerable-app/`. Use **obviously fake** values for any key, such as `DEMOfakeKey…`, and never a real one.
3. Add the rule ID to the expected set in `tests/test_quick_scan.py`.
4. Make sure the clean-app test still passes, so the new rule doesn't flag safe code.
5. Run the tests:
   ```bash
   python3 -m unittest discover tests
   ```

## Severity guide

| Severity | Meaning |
|---|---|
| critical | Anyone on the internet can read or change private data, or a secret is exposed |
| high | Exploitable with little effort |
| medium | Weakens security, or needs a human to confirm |
| low | Good practice |

## Rules

- The scanner stays dependency-free (Python standard library only).
- Never print a full secret. Use `mask()`.
- No exploit code, and nothing that attacks live systems. This project reviews source code.
- Keep explanations in plain language for non-experts.
