from pathlib import Path
import ast

def write_python_script(name: str, source: str, output_dir: Path) -> Path:
    """Write syntactically valid Python for review; never execute it."""
    if not name.endswith(".py") or Path(name).name != name:
        raise ValueError("Use a plain filename ending in .py")
    ast.parse(source)
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / name
    if target.exists():
        raise FileExistsError(target)
    target.write_text(source.rstrip() + "\n", encoding="utf-8")
    return target
