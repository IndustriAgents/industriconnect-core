"""The core stays free of third-party, MCP SDK and protocol imports."""

import ast
import sys
from importlib.metadata import requires, version
from pathlib import Path

import industriconnect_core


def test_source_imports_only_the_standard_library():
    root = Path(industriconnect_core.__file__).parent
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module]
            else:
                continue
            for name in names:
                assert name.split(".")[0] in sys.stdlib_module_names, f"{path.name}: {name}"


def test_package_metadata():
    assert not requires("industriconnect-core")
    assert version("industriconnect-core") == industriconnect_core.__version__
