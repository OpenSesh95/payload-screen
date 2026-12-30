# Changelog

All notable changes are recorded here. This project follows semantic versioning.

## 0.1.0 — 2026-12-29

### Core library
- `screen(text)` — scan text, return findings sorted by position.
- `redact(text)` — replace every finding with `<redacted:detector_name>`.
- `screen_record(record, allow_fields, free_text)` — gate a record dict
  before it is stored or sent. Extra fields refuse outright; findings in
  free-text fields raise `Refused`.
- `Finding` — frozen dataclass: detector, kind, start, end, line, preview
  (always masked — full value never exposed).
- `Refused` — ValueError subclass carrying findings and the offending field.

### Detector catalogue (18 detectors, 3 kinds)
- **secret** (12): private-key, aws-access-key, github-token, slack-token,
  google-api-key, stripe-secret-key, llm-api-key, jwt, bearer-header,
  password-assignment, dotenv-secret, url-credentials.
- **pii** (4): email, card-number (Luhn-validated), us-ssn, phone.
- **infra** (2): private-ipv4 (RFC 1918 + CGNAT), tailnet-hostname.
- Validators cut false positives: Luhn for card numbers, env-name check
  for password assignments, RFC 1918 check for private IPs.
- Catalogue order defines priority — earlier detectors suppress overlapping
  later matches.

### CLI
- `payload-screen scan` — exit 0 (clean) or 1 (findings). Pre-commit friendly.
- `payload-screen redact` — write redacted copy to stdout.
- `payload-screen list` — print the detector catalogue.
- `--kinds` filter (secret, pii, infra), `--skip` individual detectors,
  `--json` output.
- 2 MB file size cap per file.

### Pre-commit hook
- `.pre-commit-hooks.yaml` — drop-in hook scanning for all three kinds.

### Testing
- 33 tests covering every detector, clean-text negatives, Luhn validation,
  masking invariant, overlap suppression, allow-marker, kind/skip filters,
  redaction, record gating, CLI exit codes, and JSON output.
- CI on Python 3.10–3.13 with ruff linting.

### Examples
- `examples/logging_filter.py` — redacting `logging.Filter`.
- `examples/pre-commit-config.yaml` — repo integration.

### Documentation
- `docs/ARCHITECTURE.md` — parts diagram, data flow, invariants, detector
  catalogue table.
- `SECURITY.md` — threat model, what the library does NOT do, credential
  handling.
- `CLAUDE.md` — Mitya coding profile rules as agent instructions.

### Invariants
- Zero runtime dependencies (stdlib only).
- Previews never leak the full matched value.
- Frozen findings (immutable dataclass).
- `screen:allow` per-line escape hatch for documented fakes.
- Test credentials assembled at runtime — no literals in source.

### License
- Apache-2.0.
