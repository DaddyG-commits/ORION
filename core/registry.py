import json
from pathlib import Path

class ModuleRegistry:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text("{}\n", encoding="utf-8")

    def _read(self) -> dict:
        return json.loads(self.path.read_text(encoding="utf-8"))

    def list_modules(self) -> list[dict]:
        return [{"name": name, **record} for name, record in self._read().items()]

    def get(self, name: str) -> dict | None:
        return self._read().get(name)

    def register(self, name: str, source: str, approved: bool = False) -> None:
        data = self._read()
        data[name] = {"source": source, "approved": approved}
        self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
