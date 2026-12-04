"""Hexagonal boundary (statement Section 19): the core imports no adapter or framework.

Fails the build if any module in chabagan/core imports something outside the
standard library and chabagan.core itself.
"""
import ast
import sys
from pathlib import Path

CORE = Path(__file__).resolve().parents[1] / "chabagan" / "core"
STDLIB = set(sys.stdlib_module_names) | {"__future__"}


def _imports(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.lineno, node.module


def test_core_imports_only_stdlib_and_core():
    violations = []
    for path in sorted(CORE.rglob("*.py")):
        for lineno, module in _imports(path):
            top = module.split(".")[0]
            if module == "chabagan.core" or module.startswith("chabagan.core."):
                continue
            if top in STDLIB:
                continue
            violations.append(f"{path.name}:{lineno} imports {module}")
    assert not violations, "core must not import adapters or third-party code:\n" + "\n".join(violations)
