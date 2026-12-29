"""Fake secrets are assembled at runtime so this file never contains a literal credential
(and never trips a host's push protection)."""

import json

import pytest

from payload_screen import Refused, redact, screen, screen_record
from payload_screen.cli import main
from payload_screen.detectors import luhn_ok

AWS = "AKIA" + "Z" * 4 + "EXAMPLE1" + "QRST"
GH = "ghp_" + "a1B2" * 9
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
JWT = "eyJ" + "hbGciOiJIUzI1" + ".eyJ" + "zdWIiOiIxMjM0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
CARD = "4111 1111 1111 1111"  # the standard test Visa number; passes Luhn


def names(text, **kw):
    return [f.detector for f in screen(text, **kw)]


@pytest.mark.parametrize("value,expected", [
    (AWS, "aws-access-key"),
    (GH, "github-token"),
    (PEM, "private-key"),
    (JWT, "jwt"),
    ('password = "' + "hunter2hunter2" + '"', "password-assignment"),
    ("DB_PASSWORD=" + "hunter2hunter2", "dotenv-secret"),
    ("postgres://app:" + "s3cretpass" + "@db.internal:5432/x", "url-credentials"),
    ("Authorization: Bearer " + "abc123" * 4, "bearer-header"),
    ("reach me at someone@example.com", "email"),
    (CARD, "card-number"),
    ("ssn 123-45-6789", "us-ssn"),
    ("call +1 415 555 0134", "phone"),
    ("db at 10.0.4.17", "private-ipv4"),
    ("node at 100.101.102.103", "private-ipv4"),
    ("ssh box.tail1234.ts.net", "tailnet-hostname"),
])
def test_detectors_fire(value, expected):
    assert expected in names(value)


@pytest.mark.parametrize("clean", [
    "the quick brown fox",
    "version 1.2.3.4 of the tool",          # dotted but not a private IP
    "public dns 8.8.8.8",
    "order 1234 5678 9012 3456",            # 16 digits that fail Luhn
    "AKIA is a prefix, not a key",
    "password: short",                       # under 8 chars
    "token = os.environ.get('TOKEN')",       # code that reads a secret is not a secret
    "API_TOKEN=${API_TOKEN}",                # a reference, not a value
    'token_env = "HEARTBEAT_TOKEN"',         # names an env var
])
def test_clean_text_passes(clean):
    assert screen(clean) == []


def test_luhn():
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")


def test_preview_never_shows_full_value():
    f = screen(GH)[0]
    assert GH not in f.preview and f.preview.startswith("ghp_")


def test_overlaps_reported_once_by_priority():
    text = "Authorization: Bearer " + JWT
    found = screen(text)
    assert len(found) == 1


def test_allow_marker_skips_line():
    text = f"key = {AWS}  # screen:allow (documented fake)\nreal {AWS}"
    found = screen(text)
    assert len(found) == 1 and found[0].line == 2


def test_kinds_and_skip_filter():
    text = f"{AWS} someone@example.com"
    assert names(text, kinds=["secret"]) == ["aws-access-key"]
    assert names(text, skip=["email"]) == ["aws-access-key"]


def test_redact():
    out = redact(f"user someone@example.com key {AWS}")
    assert out == "user <redacted:email> key <redacted:aws-access-key>"


def test_screen_record_allowlist_and_free_text():
    ok = screen_record({"task": "sweep", "note": "done"}, allow_fields=["task", "note"], free_text=["note"])
    assert ok == {"task": "sweep", "note": "done"}
    with pytest.raises(ValueError, match="allowlist"):
        screen_record({"task": "x", "payload": "..."}, allow_fields=["task"])
    with pytest.raises(Refused) as exc:
        screen_record({"note": f"leaked {GH}"}, free_text=["note"])
    assert exc.value.field == "note"


def test_cli_scan_exit_codes(tmp_path, capsys):
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing here\n")
    dirty = tmp_path / "dirty.env"
    dirty.write_text(f"GITHUB={GH}\n")
    assert main(["scan", str(clean)]) == 0
    assert main(["scan", str(clean), str(dirty)]) == 1
    out = capsys.readouterr().out
    assert "dirty.env:1: github-token" in out and GH not in out


def test_cli_json(tmp_path, capsys):
    f = tmp_path / "a.txt"
    f.write_text("mail someone@example.com\n")
    main(["scan", "--json", str(f)])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["detector"] == "email"
