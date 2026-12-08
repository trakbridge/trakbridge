#!/usr/bin/env python3
# ABOUTME: Release check: fails when the README's "**TrakBridge vX.Y.Z**"
# ABOUTME: footer doesn't match the git tag being released.
"""Check that README.md names the version being released.

Usage: check_readme_version.py <tag> [--readme PATH]

A tag such as v2.3.1, 2.3.1, v2.3.1-rc1 or v2.3.1+build.5 is compared
by its X.Y.Z part. Exits 0 on a match, 1 otherwise.
"""

import argparse
import re
import sys
from pathlib import Path

TAG_PATTERN = re.compile(r"^v?(\d+\.\d+\.\d+)(?:[-+].*)?$")
README_PATTERN = re.compile(r"\*\*TrakBridge v(\d+\.\d+\.\d+)\*\*")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="Git tag being released, e.g. v2.3.1")
    parser.add_argument("--readme", default="README.md", type=Path)
    args = parser.parse_args()

    tag_match = TAG_PATTERN.match(args.tag)
    if not tag_match:
        print(f"'{args.tag}' is not a version tag (vX.Y.Z)", file=sys.stderr)
        return 1
    tag_version = tag_match.group(1)

    readme_match = README_PATTERN.search(args.readme.read_text())
    if not readme_match:
        print(
            f"No '**TrakBridge vX.Y.Z**' line found in {args.readme}",
            file=sys.stderr,
        )
        return 1
    readme_version = readme_match.group(1)

    if readme_version != tag_version:
        print(
            f"README says v{readme_version} but the tag is v{tag_version}. "
            f"Update the '**TrakBridge v…**' line in {args.readme} and "
            "re-tag.",
            file=sys.stderr,
        )
        return 1

    print(f"README version matches v{tag_version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
