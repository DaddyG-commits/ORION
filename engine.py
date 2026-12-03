from pathlib import Path
from typing import Any
from ai.brain import OllamaBrain
from core.registry import ModuleRegistry
from core.loader import SafeModuleLoader

class OrionEngine:
    """Coordinates AI requests and explicitly approved local modules."""
    def __init__(self) -> None:
        self.root = Path(__file__).resolve().parent
        self.registry = ModuleRegistry(self.root / "config" / "module_registry.json")
        self.loader = SafeModuleLoader(self.root)
        self.ai = OllamaBrain()

    def ask(self, task: str) -> str:
        if not task:
            return "Please provide a task."
        return self.ai.ask(task)

    def discover_modules(self) -> list[str]:
        """Discover candidates only; discovery never grants execution permission."""
        return [p.stem for p in (self.root / "modules").glob("*.py") if not p.name.startswith("_")]

    def import_approved_module(self, module_name: str) -> Any:
        record = self.registry.get(module_name)
        if not record or not record.get("approved", False):
            raise PermissionError(f"Module '{module_name}' is not approved.")
        return self.loader.load_local_module(module_name)

    def status(self) -> str:
        return (f"Root: {self.root}\nOllama endpoint: {self.ai.base_url}\n"
                f"Model: {self.ai.model or 'not configured'}\n"
                f"Registered modules: {len(self.registry.list_modules())}\n"
                "Execution policy: explicit approval required")
