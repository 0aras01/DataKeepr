"""PyInstaller entry point: run the DataKeepr command line."""

from partition_auditor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
