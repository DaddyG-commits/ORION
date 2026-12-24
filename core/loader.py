from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any


class SafeModuleLoader:
    """
    Loads local Python modules from ORION/modules.

    This loader is not a sandbox. Importing a module executes its
    top-level code. Only load reviewed components.
    """

    _NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    def __init__(self, project_root: Path | str) -> None:
        self.project_root = Path(project_root).resolve()
        self.module_dir = (self.project_root / "modules").resolve()

    @classmethod
    def _normalize_module_name(cls, module_name: str) -> str:
        if not isinstance(module_name, str):
            raise ValueError("Invalid module name.")

        cleaned = module_name.strip()
        if "\n" in cleaned or "\r" in cleaned or len(cleaned) > 128:
            raise ValueError("Module name must be a short identifier, not source code.")

        if cleaned.endswith(".py"):
            cleaned = cleaned[:-3]

        if not cls._NAME_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid module name: {module_name!r}")

        return cleaned

    def load_local_module(self, module_name: str) -> ModuleType:
        safe_name = self._normalize_module_name(module_name)
        path = (self.module_dir / f"{safe_name}.py").resolve()

        if path.parent != self.module_dir or not path.is_file():
            raise FileNotFoundError(
                f"Module must be a local Python file in {self.module_dir}."
            )

        spec_name = f"orion_module_{safe_name}"
        spec = importlib.util.spec_from_file_location(
            spec_name,
            path,
        )

        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load module: {safe_name}")

        module = importlib.util.module_from_spec(spec)
        previous = sys.modules.get(spec_name)
        sys.modules[spec_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception:
            if previous is None:
                sys.modules.pop(spec_name, None)
            else:
                sys.modules[spec_name] = previous
            raise
        return module

    def discover(self, modules_dir: Path | str | None = None) -> list[str]:
        target_dir = Path(modules_dir).resolve() if modules_dir is not None else self.module_dir
        if not target_dir.is_dir():
            return []

        names: list[str] = []
        for entry in sorted(target_dir.glob("*.py")):
            if entry.name.startswith("_"):
                continue
            if self._NAME_RE.fullmatch(entry.stem):
                names.append(entry.stem)
        return names

    def execute(self, module_name: str, input_data: dict[str, Any] | None = None) -> dict[str, Any]:
        module = self.load_local_module(module_name)
        payload = dict(input_data or {})

        runner = getattr(module, "run", None)
        if not callable(runner):
            runner = getattr(module, "execute", None)
        if not callable(runner):
            raise RuntimeError(
                f"Module '{module_name}' does not expose a callable run(input_data) function."
            )

        result = runner(payload)
        if result is None:
            return {"status": "error", "module": module_name, "error": "module run() returned None"}
        return result if isinstance(result, dict) else {"result": result}
