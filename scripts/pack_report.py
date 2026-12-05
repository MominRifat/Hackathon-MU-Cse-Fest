"""Run the 200-case validation pack and write an executed report to docs/validation-pack/README.md."""
from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = ROOT / "docs" / "validation-pack"
XML_PATH = REPORT_DIR / "junit.xml"
MD_PATH = REPORT_DIR / "README.md"


def main() -> int:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "pytest", "tests/test_validation_pack.py", f"--junitxml={XML_PATH}", "-q"]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    tree = ET.parse(XML_PATH)
    suite = tree.find(".//testsuite")
    total = int(suite.attrib["tests"])
    failures = int(suite.attrib["failures"])
    errors = int(suite.attrib["errors"])
    skipped = int(suite.attrib["skipped"])
    elapsed = float(suite.attrib["time"])
    passed = total - failures - errors - skipped

    by_group: dict[str, list[str]] = {}
    for tc in suite.findall(".//testcase"):
        name = tc.attrib["name"].split("[")[0]
        status = "FAIL" if tc.find("failure") is not None or tc.find("error") is not None else "PASS"
        by_group.setdefault(name, []).append(status)

    lines = [
        "# Validation Pack Report (`CHA-TC-001` .. `CHA-TC-200`)",
        "",
        f"- **Executed at (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Command:** `{' '.join(cmd)}`",
        f"- **Result:** **{passed} / {total} passed** (`failures={failures}`, `errors={errors}`, "
        f"`skipped={skipped}`, `duration={elapsed:.2f}s`)",
        "",
        "| Suite | Cases | Passed | Failed |",
        "|---|---:|---:|---:|",
    ]
    for name, statuses in by_group.items():
        p_cnt = sum(1 for s in statuses if s == "PASS")
        f_cnt = len(statuses) - p_cnt
        lines.append(f"| `{name}` | {len(statuses)} | {p_cnt} | {f_cnt} |")

    MD_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {MD_PATH} ({passed}/{total} passed in {elapsed:.2f}s)")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
