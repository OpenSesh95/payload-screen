# CLAUDE.md — payload-screen

This file encodes the repo's coding profile (v1.1.0) as agent instructions
for Claude Code sessions working in this repo.

## The gate rule

Every change that lands on `main` must carry a recorded profile pass: the
12 rules below, checked in the PR template. No pass, no landing.

## Operating rules (v1.0.0)

1. **Plain language** — explain the change in the PR body in plain English,
   or it isn't ready (Karpathy).
2. **Delete special cases** — prefer the edit that removes a special case
   over the edit that adds one (Torvalds). A regression is a stop, not a note.
3. **Claims carry evidence** — every claim in a design or README carries its
   evidence or is labelled unverified (Patel / Salander).
4. **Measure before optimizing** — profile before refactoring (Carmack).
5. **Ship the smallest complete thing** — completeness is a feature (Bellard).
6. **Privacy and authority are architectural** — if a step needs access it
   wasn't granted, the design is wrong, not the gate (Finch / Root line).
7. **Test before landing** — untested tooling never touches a live repo; the
   test call comes first (Q).
8. **Surface blockers once** — early, with a proposed fix, never drip-fed
   (Chloe).

## Judged attributes (v1.1.0 amendment)

9. **Style** — naming, formatting, idiom, lint. Judged against Karpathy
   (code as explanation), Bellard (small, complete, correct), Torvalds
   (taste as removal of special cases).
10. **Codebase consistency** — the change fits existing patterns; foreign
    patterns imported without reason fail.
11. **Code-level documentation** — the module's face carries its contract:
    what it does, its invariants, and its failure behavior.
12. **Landing integrity** — landed bytes verified against reviewed bytes;
    CI green at landing (Q / Salander).

## Repo-specific constraints

- **Zero runtime dependencies.** stdlib only. No pip deps at runtime.
- **Previews are masked.** The `Finding.preview` field never contains the
  full matched value. `_mask()` truncates and obscures. Any change that
  leaks a matched value into output is a stop.
- **Detector catalogue order is priority.** A match from an earlier detector
  suppresses overlapping matches from later ones. Do not reorder DETECTORS
  without understanding the priority implications.
- **`screen:allow` is the escape hatch.** Lines containing `screen:allow`
  are skipped. This is for documented fakes in tests and docs. Never use
  it to suppress a real finding.
- **Luhn validation for card numbers.** The card-number detector runs
  Luhn checks to cut false positives. Never remove this validation.
- **Pre-commit hook contract.** `payload-screen scan` exits 0 (clean) or
  1 (findings). Do not change these exit codes.

## Documentation standard (Variant A)

- TLDR with emoji header at the top of every doc.
- Architecture diagrams (ASCII art in markdown).
- Tables for config and detector catalogues.
- Runnable examples.
- Honest limits section — say what it doesn't catch.

## Scrub rule — absolute

No secrets, credentials, OTPs, private identifiers, or health/financial
data in any file, comment, or test. Fake credentials in tests must be
assembled at runtime (the test suite already does this).
