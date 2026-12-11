"""Compatibility alias entry point for `python -m cve_sentinel`."""

from CVE_Tool.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
