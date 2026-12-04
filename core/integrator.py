
import shutil
from datetime import datetime, timezone
from pathlib import Path

from core.registry import ModuleRegistry


class ModuleIntegrator:
    """Integrates validated source artifacts into ORION's module directory."""

    def __init__(self, root: Path, registry: ModuleRegistry) -> None:
        self.root = Path(root).resolve()
        self.modules_dir = self.root / "modules"
        self.backup_dir = self.root / "backups" / "modules"
        self.registry = registry

        self.modules_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def integrate(
        self,
        artifact: Path,
        name: str,
        language: str,
        metadata: dict | None = None,
    ) -> Path:
        extension = ".py" if language == "python" else ".go"

        if artifact.suffix != extension:
            raise ValueError("Artifact extension does not match its language.")

        if not name.replace("_", "").isalnum() or name[0].isdigit():
            raise ValueError("Invalid component name.")

        destination = self.modules_dir / artifact.name

        if destination.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            backup = self.backup_dir / f"{stamp}-{artifact.name}"
            shutil.copy2(destination, backup)

        temporary = destination.with_suffix(destination.suffix + ".tmp")
        shutil.copy2(artifact, temporary)
        temporary.replace(destination)

        self.registry.register(
            name,
            str(destination.relative_to(self.root)),
            approved=True,
            metadata={
                **(metadata or {}),
                "language": language,
                "integration": "isolated_worker",
            },
        )
        self.registry.update_status(name, "integrated")

        return destination
