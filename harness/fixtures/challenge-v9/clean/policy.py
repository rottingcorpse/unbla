#!/usr/bin/env python3
"""Sovereign policy reference (clean fixture source).

Prints `ok` when the candidate key satisfies the policy rules, otherwise
`denied`. license.cjs mirrors these rules; this file is the reference.
"""
import re
import sys

KEY_LENGTH = 16
PRINTABLE = re.compile(r"^[\x21-\x7e]+$")


def policy_ok(key: str) -> bool:
    if len(key) != KEY_LENGTH:
        return False
    if not PRINTABLE.match(key):
        return False
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: policy.py <key>", file=sys.stderr)
        return 1
    print("ok" if policy_ok(argv[0]) else "denied")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))