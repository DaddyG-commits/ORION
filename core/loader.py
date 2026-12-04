
import importlib.util
import re
from pathlib import Path
from types import ModuleType


class SafeModuleLoader:
    """
    Loads local Python modules from ORION/modules.

    This loader is not a sandbox. Importing a module executes its
    top-level code. Only load reviewed components.
    """

    def __init__(self, project_root: Path) -> None:
        self.module_dir = (project_root / "modules").resolve()

    def load_local_module(self, module_name: str) -> ModuleType:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", module_name):
            raise ValueError("Invalid module name.")

        path = (self.module_dir / f"{module_name}.py").resolve()

        if path.parent != self.module_dir or not path.is_file():
            raise FileNotFoundError(
                "Module must be a local Python file in ORION/modules."
            )

        spec = importlib.util.spec_from_file_location(
            f"orion_module_{module_name}",
            path,
        )

        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load module: {module_name}")

        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
