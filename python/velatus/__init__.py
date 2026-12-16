"""Velatus: A Python library for masking sensitive information in logs."""

from __future__ import annotations

import logging
import sys

from .velatus import SecretFormatter

log = logging.getLogger(__name__)
log.addHandler(logging.NullHandler())


def mask_handlers(
    secrets: list[str], handlers: list[logging.Handler], mask: str | None = None
) -> None:
    """Install a SecretFormatter on all given handlers."""
    if not secrets:
        raise ValueError("At least one secret must be provided")

    first = None
    for handler in handlers:
        if first is None:
            first = SecretFormatter(
                secrets=secrets, mask=mask, existing_formatter=handler.formatter
            )
            formatter = first
        else:
            formatter = first._with_formatter(handler.formatter)
        handler.setFormatter(formatter)


def mask_exceptions(secrets: list[str], mask: str | None = None) -> None:
    """Install a SecretFormatter as sys.excepthook."""
    if not secrets:
        raise ValueError("At least one secret must be provided")
    exc_formatter = SecretFormatter(secrets=secrets, mask=mask)
    sys.excepthook = exc_formatter.handle_exception


__all__ = [
    "SecretFormatter",
    "__doc__",
    "mask_exceptions",
    "mask_handlers",
]
