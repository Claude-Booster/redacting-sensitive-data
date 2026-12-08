# Test report

Command: `python -B tests/run_tests.py` (stdlib unittest). Sensitive-looking fixtures are built from string fragments at test time; the only committed fixture is a benign text file.

| group | tests | covers |
|---|---|---|
| Positive | 8 | all pattern types redacted, typed consistent tokens, key kept, golden output, report has no values, line and column, idempotence, CRLF preserved |
| Negative | 5 | clean text unchanged, Luhn-invalid and bad-IP kept, allowlist, disable and custom policy |
| Edge | 12 | empty, oversize, 20000-line input, pathological long tokens (speed), binary, non-UTF-8, unicode, missing path, directory, bad args, bad policy, input not modified |
| Injection | 2 | embedded directive treated as data; SKILL.md states data-not-instructions and fail-closed |
| Worked example | 2 | checklist assertions, no raw values in the example |
| Pattern data | 2 | catalog compiles and ids unique, validators |
| SKILL validator | 9 | frontmatter, body under 500 lines, referenced files exist, required files, no hidden or forbidden content, static SVGs, script free of flagged APIs (AST), no absolute paths |
| Eval schema and fixtures | 3 | at least 5 scenarios, every eval file is built by the tests, built files behave as the scenarios describe |
| Policy and patterns | 9 | no look-around in any pattern, output tokens never match raw patterns, Bearer, uppercase custom types, 12 malformed policies fail closed, glued digits and dotted versions are not card or IP, assignment does not cross a newline |

Result: 52 tests run, 52 passed, 0 failed.

Defects found and fixed during the build and review: card fixture was not Luhn-valid (test bug); re-scan matched its own tokens (script now ignores `[TYPE_n]` tokens); quadratic overlap check and line counting made 20000 findings take 45 s (now under 1 s); look-around patterns that the Grep tool rejects were rewritten; patterns matching their own output tokens were tightened; malformed policies used to crash and now exit 2.

Behaviors that depend on model reasoning (contextual names and hosts, confidence labels, human gate) are covered by the worked-example checklist and eval.json expected behaviors, not by automated execution.

SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification.
