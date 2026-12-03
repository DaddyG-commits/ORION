import importlib.util
from pathlib import Path
import re

class SafeModuleLoader:
    """Loads reviewed Python files from ORION/modules. This is not a sandbox."""
    def __init__(self, project_root: Path) -> None:
        self.module_dir = (project_root / "modules").resolve()

    def load_local_module(self, module_name: str):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", module_name):
            raise ValueError("Invalid module name.")
        path = (self.module_dir / f"{module_name}.py").resolve()
        if path.parent != self.module_dir or not path.is_file():
            raise FileNotFoundError("Module must be a local file in ORION/modules.")
        spec = importlib.util.spec_from_file_location(f"orion_module_{module_name}", path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load module: {module_name}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
