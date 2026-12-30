# Security

> **TLDR:** payload-screen is a pattern-matching seatbelt, not a guarantee.
> It catches known shapes. It cannot judge context, detect novel formats,
> or prevent a determined leak through a channel it doesn't watch.

## Reporting vulnerabilities

Report privately through GitHub's "Report a vulnerability" (Security tab →
Advisories) rather than a public issue. Include steps to reproduce and the
version you tested. You should get an acknowledgement within 7 days.

## Threat model

| Threat | Mitigation | Residual risk |
|--------|-----------|---------------|
| **Regex evasion** — encoding, splitting, or obfuscating a secret to dodge patterns | Validators (Luhn, env-name, RFC 1918) reduce false negatives; catalogue covers common token formats | Novel formats, Unicode tricks, base64-wrapped secrets, or multi-line splits will bypass detection |
| **False positive fatigue** — too many hits cause operators to ignore findings | Validators prune clean text; `screen:allow` lets documented fakes pass; `skip` lets callers exclude detectors | Overly broad regex or missing validators in future detectors could erode trust |
| **Preview leakage** — the finding itself echoes the secret | `_mask()` truncates to first-4 + obscured + length; full value never stored in Finding | A bug in `_mask()` or a code path that bypasses it would leak |
| **Allow-marker abuse** — `screen:allow` used to suppress real findings | Marker is documented as test/doc-only; code review is the enforcement layer | No runtime enforcement prevents misuse |
| **Catalogue order manipulation** — reordering detectors changes priority and suppresses findings | CLAUDE.md documents the invariant; PR review catches reordering | No automated check prevents reordering |
| **Denial of service** — pathological regex input causes catastrophic backtracking | Patterns are anchored and avoid nested quantifiers; 2 MB file size cap in CLI | A future detector with a poorly constructed regex could regress this |
| **Record gate bypass** — calling the library without `screen_record` skips the allowlist | `screen_record` is documented as the gate; `screen()` and `redact()` are the lower-level tools | Callers must choose the right function for their use case |

## What this library does NOT do

- **Guarantee no leaks.** Pattern matching finds known shapes. A password
  typed into a free-text note with no label will not be caught.
- **Replace allowlists.** `screen_record(allow_fields=...)` is the proper
  gate. `screen()` alone is a seatbelt, not a fence.
- **Detect context.** It cannot tell whether "John Smith" is a public figure
  or a private individual. It catches structural PII (emails, SSNs, cards,
  phones), not semantic PII.
- **Scan binary formats.** Only text. Images, PDFs, and compiled artifacts
  are not scanned.
- **Phone home.** Zero network calls. Runs entirely offline.

## Credential handling

This project ships no credentials and reads all configuration from the
environment or a local config file you control. Never commit a filled-in
`.env` or config file. Test credentials are assembled at runtime in the
test suite — no literal secrets appear in any source file.
