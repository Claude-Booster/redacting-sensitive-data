# Detection catalog

Source of truth: `data/patterns.json`. No pattern uses look-around, so all run in the Grep tool; the private key block needs Grep multiline mode. Boundaries are checked by reasoning (a digit run glued to a longer run is not a card). Bracketed tokens such as `[SECRET_1]` never match. This page explains each entry. Overlap rule: earlier entries win; among equals the longer match wins.

| id | token type | catches | validator | severity | false-positive notes |
|---|---|---|---|---|---|
| private_key_block | PRIVATE_KEY | whole PEM private key block, BEGIN to END | none | critical | Public key and certificate blocks are not matched on purpose. |
| aws_access_key_id | AWS_KEY | access key ids with the AKIA or ASIA prefix | none | critical | The secret half has no fixed shape; it is caught by secret_assignment or Step 3. |
| github_token | GITHUB_TOKEN | classic tokens ghp, gho, ghu, ghs, ghr plus 36 or more characters | none | critical | |
| slack_token | SLACK_TOKEN | xoxb, xoxa, xoxp, xoxr, xoxs tokens | none | critical | |
| jwt | JWT | three dot-separated base64url parts starting with eyJ | none | high | A JWT is a credential and carries claims (often email, id). |
| url_credentials | URL_CREDENTIAL | the password in scheme://user:password@host | none | critical | Only the password group is replaced; user and host stay for context. |
| secret_assignment | SECRET | value after api_key, secret, token, password, passwd, pwd, auth with : or = | none | high | Medium confidence: may hit placeholders such as `password=changeme`. Keep unless allowlisted. |
| bearer_token | BEARER_TOKEN | value after an Authorization Bearer scheme word, 16 or more token characters | none | high | Only the value is replaced; the word Bearer stays. |
| email | EMAIL | addresses | none | medium | Role mailboxes (support@) are still redacted unless allowlisted. |
| payment_card | CARD | 13 to 19 digits with optional spaces or dashes | luhn | critical | Digits only count when the Luhn check passes, which removes most order and tracking numbers. |
| us_ssn | NATIONAL_ID | ddd-dd-dddd | none | critical | Other national ID formats are not in the catalog: use `custom` in policy or Step 3. |
| iban | IBAN | IBAN groups | iban (mod 97) | high | |
| phone_intl | PHONE | plus prefix then grouped digits | none | medium | |
| phone_us | PHONE | (ddd) ddd-dddd, ddd-ddd-dddd, ddd.ddd.dddd | none | medium | Hyphenated dates have 4-2-2 digit groups and do not match. |
| ipv4 | IP_ADDRESS | dotted quads | ipv4 (each octet 0-255) | low | Four-part version numbers (1.2.3.4) match; mark as review in lenient mode or allowlist. |

## Validators

- **luhn**: double every second digit from the right, subtract 9 above 9, sum must be divisible by 10; 13 to 19 digits; reject all-same-digit strings.
- **iban**: move the first four characters to the end, map letters A=10..Z=35, the integer mod 97 must equal 1; 15 to 34 characters.
- **ipv4**: exactly four parts, each 0 to 255.

## Not covered by regex (Step 3 reasoning)

Names, street addresses, dates of birth, free-text passphrases, internal hostnames, project and client names, non-US national IDs, driver-licence and passport numbers, medical record numbers, and anything the policy marks confidential.

## Adding a pattern

Add an entry to the catalog or the policy `custom` list with `id`, `type`, `regex`, and `group`. Keep patterns anchored (word boundaries or lookarounds), avoid nested unbounded quantifiers, and add a negative example before trusting it.
