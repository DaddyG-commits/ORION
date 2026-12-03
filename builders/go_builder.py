from pathlib import Path
import subprocess

def validate_go_source(source: str) -> None:
    """Use gofmt to parse/format source; does not compile or execute it."""
    proc = subprocess.run(["gofmt"], input=source, text=True, capture_output=True, timeout=15)
    if proc.returncode:
        raise ValueError(proc.stderr.strip() or "gofmt rejected source")

def write_go_source(name: str, source: str, output_dir: Path) -> Path:
    if not name.endswith(".go") or Path(name).name != name:
        raise ValueError("Use a plain filename ending in .go")
    validate_go_source(source)
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / name
    if target.exists():
        raise FileExistsError(target)
    target.write_text(source.rstrip() + "\n", encoding="utf-8")
    return target
