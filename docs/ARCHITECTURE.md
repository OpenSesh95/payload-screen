# Architecture

> **TLDR:** payload-screen is a pattern-matching gate: text goes in,
> findings come out, secrets never echo back. Three modes (scan, redact,
> gate records), one detector catalogue, zero runtime dependencies.

## Parts diagram

```
                          ┌──────────────┐
                          │  DETECTORS   │
                          │  (catalogue) │
                          │              │
                          │  18 patterns │
                          │  3 kinds:    │
                          │    secret    │
                          │    pii       │
                          │    infra     │
                          └──────┬───────┘
                                 │
              ┌──────────────────┼──────────────────┐
              │                  │                  │
              ▼                  ▼                  ▼
      ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
      │   screen()   │  │   redact()   │  │screen_record()│
      │              │  │              │  │              │
      │ → [Finding]  │  │ → clean text │  │ → dict | Err │
      └──────┬───────┘  └──────────────┘  └──────────────┘
             │
             ▼
      ┌──────────────┐
      │     CLI      │
      │              │
      │ scan · list  │
      │ redact       │
      └──────────────┘
      exit 0 | exit 1
```

## Data flow

1. **Input** — a string (from `screen()` / `redact()`) or a record dict
   (from `screen_record()`).
2. **Detector selection** — `_select()` filters by `kinds` and `skip`.
   Catalogue order is preserved; it defines priority.
3. **Pattern matching** — each detector's compiled regex runs against the
   full text. Optional validators cut false positives (Luhn for cards,
   env-name check for password assignments, RFC 1918 check for IPs).
4. **Overlap suppression** — if a match overlaps a previously taken span,
   it is dropped. First detector wins (priority by catalogue position).
5. **Allow-line filtering** — matches on lines containing `screen:allow`
   are silently dropped.
6. **Masking** — `_mask()` builds a preview: first 4 chars, then obscured,
   then total length. The full matched value never appears in output.
7. **Output** — a sorted list of `Finding` dataclasses (frozen), or the
   redacted text, or a clean record copy / `Refused` exception.

## File layout

```
src/payload_screen/
├── __init__.py         Clean public API; __version__
├── detectors.py        Detector dataclass, catalogue (DETECTORS tuple),
│                       validators (luhn_ok, _not_env_name, _private_ipv4)
├── screen.py           screen(), redact(), screen_record(), Finding, Refused
└── cli.py              argparse CLI: scan, redact, list subcommands

tests/
└── test_screen.py      33 tests: every detector, clean-text negatives,
                        masking, overlaps, allow-marker, filters, CLI

examples/
├── logging_filter.py   Redacting logging.Filter
└── pre-commit-config.yaml  Drop-in pre-commit hook config
```

## Invariants

1. **Zero runtime dependencies.** Only stdlib. Dev deps (pytest, ruff) are
   optional.
2. **Previews never leak.** `Finding.preview` is always masked. The full
   matched value is never stored, logged, or returned.
3. **Catalogue order is priority.** Detectors in `DETECTORS` are checked in
   order. An earlier match suppresses overlapping later matches. Reordering
   changes behavior.
4. **Validators cut false positives, never true positives.** A validator
   returns `True` to confirm a match, `False` to suppress it. A missing
   validator means every regex match is accepted.
5. **CLI exit codes are a contract.** `scan` exits 0 (clean) or 1
   (findings). Pre-commit hooks and CI depend on this.
6. **`screen:allow` is per-line.** The marker must be on the same line as
   the value to suppress it. It cannot suppress across lines.
7. **`screen_record` is fail-closed.** Extra fields (not on the allowlist)
   raise immediately. Findings in free-text fields raise `Refused`.
8. **Frozen findings.** `Finding` is a frozen dataclass — immutable after
   creation.

## Detector catalogue

| Name | Kind | Validator | What it catches |
|------|------|-----------|----------------|
| private-key | secret | — | PEM private key headers |
| aws-access-key | secret | — | AKIA/ASIA + 16 chars |
| github-token | secret | — | ghp/gho/ghu/ghs/ghr_ + 36+, github_pat_ |
| slack-token | secret | — | xox[abposr]- tokens |
| google-api-key | secret | — | AIza + 35 chars |
| stripe-secret-key | secret | — | rk_live_ / sk_live_ |
| llm-api-key | secret | — | sk-ant-/sk-proj-/sk- + 32+ |
| jwt | secret | — | eyJ...eyJ... two-dot structure |
| bearer-header | secret | — | Authorization: Bearer + 16+ |
| password-assignment | secret | _not_env_name | key=value where value isn't an env var name |
| dotenv-secret | secret | — | ENV_VAR=value on its own line |
| url-credentials | secret | — | scheme://user:pass@host |
| email | pii | — | standard email pattern |
| card-number | pii | luhn_ok | 13–19 digit sequences passing Luhn |
| us-ssn | pii | — | NNN-NN-NNNN with exclusions |
| phone | pii | — | international/US phone patterns |
| private-ipv4 | infra | _private_ipv4 | RFC 1918 + CGNAT ranges |
| tailnet-hostname | infra | — | *.*.ts.net |
