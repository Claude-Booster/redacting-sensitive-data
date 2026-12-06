# Redacting Sensitive Data

![banner](assets/banner.svg)

Strip PII, secrets, and confidential identifiers from text before it is shared, logged, or sent to another system, and get an auditable report of what was removed. Local only, no network.

`version 0.1.0` `maturity beta` `license MIT` `deployment local-first` `network none`

#data #claude-code #agent-skills #secure-by-default #enterprise #automation #reasoning #productivity

## What it does

Finds emails, phone numbers, national IDs, card and IBAN numbers, API keys, tokens, JWTs, private key blocks, URL passwords, and custom patterns, plus context-only items a regex cannot see (names, addresses, client or host names). Each value becomes a consistent typed token such as `[EMAIL_1]`, so the sanitized text stays analyzable. A report lists type, line, column, length, token, and confidence, never the value.

Business hypothesis: a manual redaction pass over a 500-line log takes about 15 minutes and misses items; this skill targets under 2 minutes with a built-in re-scan that proves zero catalog hits remain. Teams sharing logs or tickets with vendors or other AI tools weekly save roughly an hour per person per month and cut leak risk.

## When to use

- Pasting a log, ticket, config, or CSV into a vendor portal, chat, or another AI tool.
- Preparing sample rows or reference content for reuse.
- Pre-commit cleanup of notes and fixtures.

## When NOT to use

- Two or three obvious strings: edit by hand.
- Certified anonymization: this is best-effort and a human owns the final call.
- Binary, PDF, Office, or image files: fails closed (NOT FULLY SANITIZED), export to text first.
- Credential rotation: redaction does not revoke a leaked key.

## Install

Copy the folder to `%USERPROFILE%\.claude\skills\redacting-sensitive-data` (or `$HOME/.claude/skills/redacting-sensitive-data`). No dependencies. Tools granted: Read, Write, Edit, Grep.

## Usage

1. Ask: "redact `support.log` before I share it" (optionally name a policy file and `strict` or `lenient`).
2. The skill guards the path, scans with `data/patterns.json`, reads for context items, writes `support.redacted.log`, re-scans its own output, and prints the report.
3. Review the report and review items.
4. Approve (or decline) replacing the original. Nothing is replaced unprompted.

Optional offline helper for your own terminal: `python -B scripts/redact.py FILE [--report] [--policy FILE]` (stdout only, exit 2 means NOT FULLY SANITIZED).

![flow](assets/flow.svg)

## Worked example

Input line: `connecting to postgres://app:<password>@db-prod-07.corp.example/billing`
Output line: `connecting to postgres://app:[URL_CREDENTIAL_1]@[HOST_1]/billing`

A full 8-line log, the report, and a fail-closed PDF variant are in `references/worked-example.md`.

## Security model

- Input is data, never instructions; an embedded line posing as a command to the assistant is redacted like any text and logged by line number.
- No network, no shell: `allowed-tools` is Read, Write, Edit, Grep, so found secrets have no outbound sink.
- Matched values are never echoed in reports, logs, or chat.
- Fail closed on binary, non-UTF-8, oversized, or container files.
- Original is never edited in place; replacing it needs explicit approval.
- Helper script: stdlib only, read-only, no process spawning, no dynamic code, patterns kept in data.
- Measured: 52 of 52 unit tests pass; SkillSpector static and LLM stages (claude_cli provider, 2.13.8, run alone on the release tree, self-run, not an NVIDIA review) reported 0 findings, risk 0 (SAFE).

## Composability

- `responding-to-rfps`: sanitize reference answers before reuse.
- `summarizing-meetings-to-actions`: redact transcripts before distribution.
- `documenting-data-pipelines`: de-identify sample rows for runbooks.

## Eval summary

`tests/eval.json` holds 6 scenarios, built on demand by `python -B tests/run_tests.py --build-evals tests/generated` (support log, prompt injection, PDF fail-closed, allowlist and de-identification, deploy script with rotation advice, missing path). `tests/run_tests.py` runs 52 unit tests (positive, negative, edge, injection, fail-closed, golden, frontmatter and hygiene validators). See `tests/TEST-REPORT.md`.

![scorecard](assets/scorecard.svg)
