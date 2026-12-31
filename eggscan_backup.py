"""SQLite snapshots for the web download and the system installer."""

from contextlib import closing
from pathlib import Path
import platform
import shutil
import sys
import time

# The installer's read-only source snapshot runs before dependency changes.
# All application connections, including downloads, must use the same driver.
if __name__ == "__main__" or platform.machine() not in ("x86_64", "aarch64", "arm64"):
    import sqlite3
else:
    import sqlean as sqlite3

    if sqlite3.sqlite_version_info < (3, 51, 3):
        raise RuntimeError("EggScan requires a bundled SQLite with the WAL-reset fix")


class InsufficientSpace(OSError):
    """The snapshot would leave too little space for continuing writes."""


def create_backup(source: Path, destination: Path) -> None:
    """Create a new, verified standalone snapshot inside a private directory."""
    deadline = time.monotonic() + 120

    def check_progress(status, remaining, total):
        # sqlite3.backup can retry locked pages even past the connection timeout.
        if time.monotonic() > deadline:
            raise TimeoutError("SQLite backup did not finish in time")

    def read_only(path):
        return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)

    with closing(read_only(source)) as src:
        if not src.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
            raise ValueError("The source database contains no tables")
        # Count logical pages, including committed pages still in the WAL.
        pages = src.execute("PRAGMA page_count").fetchone()[0]
        page_size = src.execute("PRAGMA page_size").fetchone()[0]
        required = pages * page_size + 8 * 1024 * 1024
        free = shutil.disk_usage(destination.parent).free
        if free < required:
            raise InsufficientSpace(
                f"Not enough free space for backup ({required} bytes required, {free} available)"
            )
        destination.touch(mode=0o600, exist_ok=False)
        try:
            with closing(sqlite3.connect(destination)) as dst:
                src.backup(dst, pages=512, progress=check_progress)
                # The download only includes the main file, never sidecar files.
                dst.execute("PRAGMA journal_mode=DELETE")
            with closing(read_only(destination)) as check:
                if check.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("SQLite backup verification failed")
        except Exception:
            destination.unlink(missing_ok=True)
            raise


if __name__ == "__main__":
    try:
        create_backup(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise SystemExit(f"Backup failed: {exc}") from None
