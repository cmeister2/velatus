"""Tests for the SecretFormatter implementation."""

import io
import logging
import sys
from typing import Any
from unittest.mock import patch

import pytest
import velatus

log = logging.getLogger(__name__)


def make_log_record(msg: Any) -> logging.LogRecord:
    """Create a LogRecord with the given message."""
    return logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="test.py",
        lineno=1,
        msg=msg,
        args=None,
        exc_info=None,
    )


def test_secret_formatter_masks_message() -> None:
    """SecretFormatter should redact configured secrets."""
    formatter = velatus.SecretFormatter(
        secrets=["xxx", "yyy"],
        existing_formatter=logging.Formatter("%(message)s"),
    )

    record = make_log_record("This is a log message with secret xxx and yyy")
    masked = formatter.format(record)

    assert masked == "This is a log message with secret [MASKED] and [MASKED]"


def test_secret_formatter_custom_mask() -> None:
    """SecretFormatter should support a constant replacement mask."""
    formatter = velatus.SecretFormatter(
        secrets=["xxx"],
        mask="[REDACTED]",
        existing_formatter=logging.Formatter("%(message)s"),
    )

    record = make_log_record("Secret value xxx present")
    masked = formatter.format(record)
    assert masked == "Secret value [REDACTED] present"


def test_secret_formatter_bytes_message() -> None:
    """SecretFormatter should handle byte messages."""
    formatter = velatus.SecretFormatter(
        secrets=["xxx"],
        existing_formatter=logging.Formatter("%(message)s"),
    )

    record = make_log_record(b"Secret value xxx present")
    masked = formatter.format(record)
    # The underlying formatter converts the bytes to a string with the b'' prefix
    assert masked == "b'Secret value [MASKED] present'"


def test_secret_formatter_weird_object() -> None:
    """SecretFormatter should handle arbitrary objects."""

    class WeirdObject:
        def __str__(self) -> str:
            return "Weird object with xxx"

    formatter = velatus.SecretFormatter(
        secrets=["xxx"],
        existing_formatter=logging.Formatter("%(message)s"),
    )

    record = make_log_record(WeirdObject())
    masked = formatter.format(record)
    assert masked == "Weird object with [MASKED]"


def test_secret_formatter_requires_secret() -> None:
    """SecretFormatter should raise when no secrets are provided."""
    with pytest.raises(ValueError):
        velatus.SecretFormatter(secrets=[])


def test_secret_formatter_rejects_empty_secret() -> None:
    """SecretFormatter should reject empty strings as secrets."""
    with pytest.raises(ValueError, match="must not be empty"):
        velatus.SecretFormatter(secrets=[""])


def test_secret_formatter_uses_longest_overlapping_secret() -> None:
    """SecretFormatter should not leak suffixes from overlapping secrets."""
    formatter = velatus.SecretFormatter(
        secrets=["abc", "abcd"],
        existing_formatter=logging.Formatter("%(message)s"),
    )

    record = make_log_record("Secret value abcd present")
    masked = formatter.format(record)
    assert masked == "Secret value [MASKED] present"


def test_secret_formatter_treats_custom_mask_as_literal() -> None:
    """SecretFormatter should not interpret $ sequences in custom masks."""
    formatter = velatus.SecretFormatter(
        secrets=["xxx"],
        mask="$1",
        existing_formatter=logging.Formatter("%(message)s"),
    )

    record = make_log_record("Secret value xxx present")
    masked = formatter.format(record)
    assert masked == "Secret value $1 present"


def test_mask_handlers_installs_formatter() -> None:
    """mask_handlers should wrap handlers with SecretFormatter."""
    handler = logging.StreamHandler(io.StringIO())

    velatus.mask_handlers(["xxx"], [handler])

    assert isinstance(handler.formatter, velatus.SecretFormatter)

    record = make_log_record("Contains xxx value")
    formatted = handler.format(record)
    assert formatted == "Contains [MASKED] value"


def test_mask_handlers_requires_secrets() -> None:
    """mask_handlers should reject empty secret lists."""
    with pytest.raises(ValueError):
        velatus.mask_handlers([], [])


def test_mask_handlers_rejects_empty_secret() -> None:
    """mask_handlers should reject empty strings as secrets."""
    handler = logging.StreamHandler(io.StringIO())

    with pytest.raises(ValueError, match="must not be empty"):
        velatus.mask_handlers([""], [handler])


def test_mask_exceptions_masks_sys_excepthook() -> None:
    """mask_exceptions should redact secrets written by sys.excepthook."""
    original_hook = sys.excepthook
    original_stderr = sys.stderr

    try:
        velatus.mask_exceptions(["supersecret"])

        buffer = io.StringIO()
        sys.stderr = buffer

        sys.excepthook(ValueError, ValueError("supersecret"), None)

        output = buffer.getvalue()
        assert "[MASKED]" in output
        assert "supersecret" not in output
    finally:
        sys.stderr = original_stderr
        sys.excepthook = original_hook


def test_mask_exceptions_handles_custom_exception_constructor() -> None:
    """mask_exceptions should not rebuild exceptions while redacting."""

    class CustomError(Exception):
        def __init__(self, message: str, code: int) -> None:
            super().__init__(message, code)

    original_hook = sys.excepthook
    original_stderr = sys.stderr

    try:
        velatus.mask_exceptions(["supersecret"])

        buffer = io.StringIO()
        sys.stderr = buffer

        sys.excepthook(CustomError, CustomError("supersecret", 7), None)

        output = buffer.getvalue()
        assert "[MASKED]" in output
        assert "supersecret" not in output
        assert "CustomError" in output
    finally:
        sys.stderr = original_stderr
        sys.excepthook = original_hook


def test_redact_reuses_plain_strings() -> None:
    """Return the same plain string on a miss, even with non-ASCII text."""
    formatter = velatus.SecretFormatter(["秘密"])
    message = "résumé " * 100
    assert formatter.redact(message=message) is message
    assert formatter.redact(message + "秘密") == message + "[MASKED]"


def test_formatter_result_types() -> None:
    """Reuse plain strings and convert other formatter results to plain strings."""

    class Echo(logging.Formatter):
        def format(self, record: logging.LogRecord) -> Any:
            return record.msg

    class CustomString(str):
        def __str__(self) -> str:
            return "secret"

    formatter = velatus.SecretFormatter(["secret"], existing_formatter=Echo())
    message = "résumé " * 100
    assert formatter.format(make_log_record(message)) is message
    result = formatter.format(make_log_record(CustomString("safe")))
    assert type(result) is str
    assert result == "safe"
    assert formatter.format(make_log_record(CustomString("secret"))) == "[MASKED]"
    assert formatter.format(make_log_record(["secret"])) == "['[MASKED]']"
    with pytest.raises(UnicodeEncodeError):
        formatter.format(make_log_record("\udfff"))


def test_mask_handlers_shares_rules() -> None:
    """Compile once and preserve each handler's format and the literal mask."""
    handlers: list[logging.Handler] = [logging.StreamHandler() for _ in range(3)]
    handlers[0].setFormatter(logging.Formatter("first: %(message)s"))
    handlers[2].setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    with patch("velatus.SecretFormatter", wraps=velatus.SecretFormatter) as constructor:
        velatus.mask_handlers(["abc", "abc", "abcd"], handlers, mask="$1")
        constructor.assert_called_once()

    record = make_log_record("value abcd")
    assert [handler.format(record) for handler in handlers] == [
        "first: value $1",
        "value $1",
        "INFO: value $1",
    ]
    handlers[0].setFormatter(None)
    assert handlers[1].format(record) == "value $1"


def test_mask_handlers_keeps_groups_separate() -> None:
    """Sharing ends at the boundary of each mask_handlers call."""
    first, second = logging.StreamHandler(), logging.StreamHandler()
    velatus.mask_handlers(["one"], [first])
    velatus.mask_handlers(["two"], [second], mask="")
    record = make_log_record("one-two")
    assert first.format(record) == "[MASKED]-two"
    assert second.format(record) == "one-"
