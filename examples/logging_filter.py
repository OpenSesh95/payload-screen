"""Redact every log line on its way out, so a stray token in an exception never reaches the log."""

import logging

from payload_screen import redact


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


logging.basicConfig(level=logging.INFO)
log = logging.getLogger("app")
log.addFilter(RedactingFilter())
log.info("connecting with Authorization: Bearer %s", "abcdefghijklmnopqrstuvwxyz")  # screen:allow
