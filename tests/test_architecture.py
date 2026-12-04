"""Hexagonal boundary (statement Section 19): the core imports no adapter or framework.

Fails the build if any module in chabagan/core imports something outside the
standard library and chabagan.core itself, by an absolute or a relative import.
"""
import ast
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "chabagan" / "core"
STDLIB = set(sys.stdlib_module_names) | {"__future__"}


def _imports(path: Path, root: Path = REPO):
    """(line, absolute module) for every import. A relative import is resolved against the file's package,
    so 'from ..adapters import x' in chabagan/core is seen as chabagan.adapters.x."""
    package = list(path.resolve().relative_to(root.resolve()).parts[:-1])
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                yield node.lineno, node.module
                continue
            base = package[:len(package) - (node.level - 1)] if node.level - 1 <= len(package) else ["<outside>"]
            if node.module:
                yield node.lineno, ".".join([*base, node.module])
            else:  # 'from .. import adapters': each name is a module or a name of the parent package
                for alias in node.names:
                    yield node.lineno, ".".join([*base, alias.name])


def violations(core: Path = CORE, root: Path = REPO) -> list[str]:
    found = []
    for path in sorted(core.rglob("*.py")):
        for lineno, module in _imports(path, root):
            if module == "chabagan.core" or module.startswith("chabagan.core."):
                continue
            if module.split(".")[0] in STDLIB:
                continue
            found.append(f"{path.name}:{lineno} imports {module}")
    return found


def test_core_imports_only_stdlib_and_core():
    found = violations()
    assert not found, "core must not import adapters or third-party code:\n" + "\n".join(found)


def test_the_check_catches_absolute_and_relative_violations(tmp_path):
    """The check itself is tested on a small tree: a clean module passes, each kind of violation is named."""
    core = tmp_path / "chabagan" / "core"
    (core / "sub").mkdir(parents=True)
    (core / "clean.py").write_text(
        "import json\nfrom . import other\nfrom .other import x\nfrom chabagan.core import other as o\n",
        encoding="utf-8")
    (core / "sub" / "clean.py").write_text("from .. import other\nfrom ..other import x\n", encoding="utf-8")
    assert violations(core, tmp_path) == []

    (core / "absolute.py").write_text("from chabagan.adapters import store_sqlite\nimport fastapi\n", encoding="utf-8")
    (core / "relative.py").write_text("from ..adapters import store_sqlite\nfrom .. import adapters\n",
                                      encoding="utf-8")
    (core / "sub" / "deep.py").write_text("from ...adapters.api import app\n", encoding="utf-8")
    assert violations(core, tmp_path) == [
        "absolute.py:1 imports chabagan.adapters",
        "absolute.py:2 imports fastapi",
        "relative.py:1 imports chabagan.adapters",
        "relative.py:2 imports chabagan.adapters",
        "deep.py:1 imports chabagan.adapters.api",
    ]
