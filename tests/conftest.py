import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Point at a regenerated fixture set to prove nothing is hard-coded:
#   CHABAGAN_FIXTURES=/tmp/seed7 python -m pytest
FIXTURES = Path(os.environ["CHABAGAN_FIXTURES"]) if os.environ.get("CHABAGAN_FIXTURES") else None
ACCEPTANCE = ROOT / "pset_final" / "tests" / "acceptance"
