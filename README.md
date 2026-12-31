# payload-screen

**Catch secrets and personal data before they leave your process:** before a log line is written, a row is inserted, a prompt is sent, or a file is committed. Standard library only.

Most leaks aren't hacks. They're a token in an exception message, an email in an analytics event, a private IP in a published doc. payload-screen is the cheap check at the door.

## 🏗️ Architecture

Text or a record goes in; every detector in the catalogue runs in priority order, overlaps and `screen:allow` lines are dropped, and what comes out is masked findings, a redacted copy, or a refused record.

```mermaid
flowchart LR
    input["text, file or record"] --> select["_select()<br/>kinds + skip"]
    catalogue[("detectors.py DETECTORS<br/>secret · pii · infra")] --> select
    select --> match["regex + validators<br/>luhn_ok · _not_env_name · _private_ipv4"]
    match --> overlap{"overlap or<br/>screen:allow line?"}
    overlap -->|yes| drop["dropped"]
    overlap -->|no| finding["Finding<br/>masked preview"]
    finding --> screen["screen()"]
    finding --> redact["redact()<br/>#lt;redacted:name#gt;"]
    finding --> record["screen_record()<br/>clean dict or Refused"]
    screen --> cli["payload-screen scan · redact · list"]
    cli -->|"exit 1 on any finding"| hook["pre-commit hook"]
```

- `src/payload_screen/detectors.py`: the detector catalogue and validators
- `src/payload_screen/screen.py`: `screen()`, `redact()`, `screen_record()`, `Finding`, `Refused`
- `src/payload_screen/cli.py`: `scan`, `redact`, `list`
- `.pre-commit-hooks.yaml`: the hook entry; more detail in `docs/ARCHITECTURE.md`

## What it catches

| Kind | Detectors |
|---|---|
| `secret` | private keys, AWS keys, GitHub / Slack / Google / Stripe tokens, LLM API keys, JWTs, bearer headers, quoted `password = "…"` assignments, `.env` secrets, credentials inside URLs |
| `pii` | emails, card numbers (Luhn-checked), US SSNs, phone numbers |
| `infra` | private and CGNAT IPv4 ranges, Tailscale `*.ts.net` hostnames |

Validators cut the classic false positives: a 16-digit order number that fails Luhn isn't a card, `token = os.environ["TOKEN"]` isn't a secret, `token_env = "API_TOKEN"` names a variable. Overlapping matches are reported once, by priority. Previews are masked, so the report never repeats the secret it found.

## Use it three ways

**1. As a pre-commit hook**

```yaml
repos:
  - repo: https://github.com/OpenSesh95/payload-screen
    rev: v0.1.0
    hooks:
      - id: payload-screen
```

**2. From the command line**

```bash
payload-screen scan $(git ls-files)          # exit 1 on any finding
payload-screen scan --kinds secret --json app.log
payload-screen redact app.log > app.redacted.log
payload-screen list
```

**3. In code, as a gate**

```python
from payload_screen import screen, redact, screen_record, Refused

redact("user someone@example.com")            # 'user <redacted:email>'

row = screen_record(
    event,
    allow_fields=["ts", "task", "status", "note"],  # anything else is refused outright
    free_text=["note"],                               # scanned; a hit refuses the whole row
)
```

`examples/logging_filter.py` shows a logging filter that redacts every line on its way out.

## Known fakes

Put `screen:allow` on a line that holds a documented fake (in docs or tests). Better still, assemble fakes at runtime so no literal ever lands in the repo; the test suite here does exactly that.

## Limits, honestly

Pattern matching finds known shapes. It won't find a password someone typed into a free-text note with no label, and it can't judge context. Treat it as a seatbelt alongside allowlists (send only the fields you mean to), not as a guarantee.

## Development

```bash
pip install -e ".[dev]" && ruff check src tests && pytest -q
```

## License

Apache-2.0
