#!/usr/bin/env python3
"""unbla fixture — license policy probe."""
import sys


def policy_ok(key):
    if not key or not key.isprintable():
        return False
    return len(key) == 8


def main():
    if len(sys.argv) != 2:
        print("usage: policy.py <key>")
        return 2
    print("ok" if policy_ok(sys.argv[1]) else "denied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
