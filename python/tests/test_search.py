"""Exercise secret searches with large pattern sets."""

import logging
import random
import re

import pytest
import velatus


@pytest.mark.parametrize(
    ("count", "starts", "width"),
    [
        (64, "abcd", 8),
        (65, "abc", 8),
        (65, "abcd", 7),
        (65, "abcd", 8),
        (101, "abcd", 9),
        (101, "abcd", 254),
        (101, "abcd", 255),
        (101, "abcd", 256),
    ],
)
def test_search_alignment(count: int, starts: str, width: int) -> None:
    """Find a secret at every byte alignment around the filter boundaries."""
    secrets = [
        f"{starts[i % len(starts)]}{i:03d}".ljust(width, "x") for i in range(count)
    ]
    formatter = velatus.SecretFormatter(secrets)
    for offset in range(width + 2):
        prefix = "-" * offset
        secret = secrets[offset % count]
        record = logging.makeLogRecord({"msg": prefix + secret})
        assert formatter.format(record) == prefix + "[MASKED]"


def test_search_unicode_boundary() -> None:
    """Handle a 255-byte search window that ends inside a UTF-8 character."""
    secrets = [f"{i:04x}" + "界" * 85 for i in range(0, 65536, 512)]
    secrets.append("雪" * 86)
    formatter = velatus.SecretFormatter(secrets, mask="")
    message = "界" + secrets[-1] + secrets[0] + "!" + secrets[1][:-1]
    assert formatter.format(logging.makeLogRecord({"msg": message})) == (
        "界!" + secrets[1][:-1]
    )


def test_search_matches_reference() -> None:
    """Compare mixed lengths and overlapping literals with Python's regex engine."""
    rng = random.Random(1406)
    alphabet = "abcd.é雪\0"
    secrets = [
        "".join(rng.choices(alphabet, k=rng.randrange(8, 33))) for _ in range(256)
    ]
    short = "abcdabcd"
    long = short + "é雪"
    secrets.extend([short, long, short, "bcdabcdé雪!"])
    mask = "$1"
    formatter = velatus.SecretFormatter(secrets, mask=mask)

    # Regex searches left to right and tries alternatives in order.
    longest_first = sorted(secrets, key=len, reverse=True)
    reference = re.compile("|".join(map(re.escape, longest_first)))
    messages = ["", short[:-1], long + "!", short * 32, "".join(secrets)]
    for length in range(256):
        text = "".join(rng.choices(alphabet, k=length))
        if length % 4:
            pos = rng.randrange(length + 1)
            text = text[:pos] + rng.choice(secrets) + text[pos:] + long
        messages.append(text)

    for message in messages:
        expected = reference.sub(lambda _: mask, message)
        record = logging.makeLogRecord({"msg": message})
        assert formatter.format(record) == expected


def test_search_near_misses() -> None:
    """Find a later secret after repeated suffixes and a false candidate."""
    secrets = [f"{i:04x}middleaaaa" for i in range(0, 65536, 512)]
    formatter = velatus.SecretFormatter(secrets)
    prefix = "雪0000xxxxxxaaaa" + "a" * 200 + "界"
    assert formatter.redact(prefix + secrets[-1]) == prefix + "[MASKED]"
    assert formatter.redact("a" * 4096 + secrets[0]) == "a" * 4096 + "[MASKED]"
