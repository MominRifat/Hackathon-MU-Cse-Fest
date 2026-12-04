"""Pack the local state under data/ into seed/data.zip, so a fresh clone starts with the same state.

    python scripts/make_seed.py

Every SQLite file is copied with the backup API (a consistent copy, including what is still in the write-ahead
log; the running platform is only read). Old backups and write-ahead files are left out. On the first start of
a clone that has no data/ folder, chabagan/bootstrap.py unpacks the archive into data/.
"""
from __future__ import annotations

import sqlite3
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA, OUT = ROOT / "data", ROOT / "seed" / "data.zip"
SKIP_SUFFIX = ("-wal", "-shm", ".log")
SKIP_TOP = ("backup-",)  # earlier backups of the store, not part of the current state


def consistent_copy(db: Path, to: Path) -> None:
    src = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    dst = sqlite3.connect(to)
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.commit()
    finally:
        src.close()
        dst.close()


def main() -> int:
    if not DATA.is_dir():
        print("there is no data/ folder to pack", file=sys.stderr)
        return 1
    OUT.parent.mkdir(exist_ok=True)
    files = 0
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in sorted(DATA.rglob("*")):
            rel = path.relative_to(DATA)
            if not path.is_file() or rel.parts[0].startswith(SKIP_TOP) or path.name.endswith(SKIP_SUFFIX):
                continue
            if path.suffix == ".db":
                copy = Path(tmp) / f"{files}.db"
                consistent_copy(path, copy)
                z.write(copy, rel.as_posix())
            else:
                z.write(path, rel.as_posix())
            files += 1
    print(f"{OUT.relative_to(ROOT)}: {files} files, {OUT.stat().st_size / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
