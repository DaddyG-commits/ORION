import shutil
from pathlib import Path

from core.registry import ModuleRegistry


class RollbackManager:
    """Restores a previous component or removes a newly integrated component."""

    def __init__(self, root: Path, registry: ModuleRegistry) -> None:
        self.root = Path(root).resolve()
        self.modules_dir = (self.root / "modules").resolve()
        self.backup_dir = (self.root / "backups" / "modules").resolve()
        self.registry = registry

        self.modules_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def rollback(self, name: str) -> str:
        record = self.registry.get(name)

        if not record:
            raise KeyError(f"Unknown component: {name}")

        source_rel = record.get("source")
        if not isinstance(source_rel, str) or not source_rel.strip():
            raise ValueError(f"Component '{name}' has no valid source path.")

        target = (self.root / source_rel).resolve()

        if target.parent != self.modules_dir:
            raise ValueError("Component path is outside the module directory.")

        backups = sorted(
            (p for p in self.backup_dir.glob(f"*-{target.name}") if p.is_file()),
            key=lambda item: item.name,
            reverse=True,
        )

        if backups:
            backup = backups[0]
            shutil.copy2(backup, target)
            result = f"Restored previous version of {name}."
        else:
            if target.exists():
                target.unlink()
            result = f"Removed integrated component {name}."

        self.registry.update_status(name, "rolled_back")
        return result

