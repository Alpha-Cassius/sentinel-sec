"""Module entrypoint for `python -m sentinel_sec`."""

import sys

from sentinel_sec.cli import main

if __name__ == "__main__":
    sys.exit(main())
