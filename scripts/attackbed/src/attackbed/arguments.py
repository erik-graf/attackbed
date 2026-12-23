"""Argument types shared by the AttackBed command-line interfaces."""

import argparse
import re


def positive_int(value: str) -> int:
    """Accept positive integer command-line arguments."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def deployment_name(value: str) -> str:
    """Accept a lowercase deployment name or prefix."""
    if not re.fullmatch(r"[a-z][a-z0-9-]*", value):
        raise argparse.ArgumentTypeError("must contain lowercase letters, digits, or hyphens")
    return value


def deployment_selection(value: str) -> list[str]:
    """Parse a deployment or inclusive range, e.g. 3,17 or lab-003:lab-017."""
    def endpoint(token: str) -> tuple[str, int]:
        if token.isdecimal():
            prefix, number = "lab", int(token)
        else:
            match = re.fullmatch(r"([a-z][a-z0-9-]*)-([0-9]{3})", token)
            if not match:
                raise argparse.ArgumentTypeError(f"invalid deployment ID: {token}")
            prefix, number = match.group(1), int(match.group(2))
        if not 1 <= number <= 500:
            raise argparse.ArgumentTypeError("deployment number must be between 1 and 500")
        return prefix, number

    separator = "," if "," in value else ":" if ":" in value else None
    if separator is None:
        prefix, number = endpoint(value)
        return [f"{prefix}-{number:03d}"]
    parts = value.split(separator)
    if len(parts) != 2:
        raise argparse.ArgumentTypeError("expected START,END or START:END")
    first_prefix, first = endpoint(parts[0])
    last_prefix, last = endpoint(parts[1])
    if first_prefix != last_prefix:
        raise argparse.ArgumentTypeError("range endpoints must use the same prefix")
    if last < first:
        raise argparse.ArgumentTypeError("range end must not precede start")
    return [f"{first_prefix}-{number:03d}" for number in range(first, last + 1)]
