from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

from core.registry import ModuleRegistry


class RollbackManager:
    """Restores a previous component or removes a newly integrated component."""

    def __init__(self, root: Path | str, registry: ModuleRegistry) -> None:
        self.root = Path(root).resolve()
        self.modules_dir = (self.root / "modules").resolve()
        self.backup_dir = (self.root / "backups" / "modules").resolve()
        self.registry = registry

        self.modules_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def _atomic_restore(self, backup: Path, target: Path) -> None:
        resolved_backup = backup.resolve()
        if resolved_backup.parent != self.backup_dir or not resolved_backup.is_file():
            raise ValueError("Backup file is outside the module backup directory.")

        temp_name = f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        temporary = self.modules_dir / temp_name
        try:
            with resolved_backup.open("rb") as src, temporary.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
                dst.flush()
                os.fsync(dst.fileno())
            try:
                shutil.copymode(resolved_backup, temporary)
            except OSError:
                pass
            temporary.replace(target)
        finally:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass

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
            self._atomic_restore(backups[0], target)
            result = f"Restored previous version of {name}."
        else:
            if target.exists():
                target.unlink()
            result = f"Removed integrated component {name}."

        if hasattr(self.registry, "update_status"):
            self.registry.update_status(name, "rolled_back")
        return result
