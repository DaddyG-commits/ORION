import ast
import os
import re
import tempfile
from pathlib import Path


def _strip_markdown_fences(source: str) -> str:
    cleaned = re.sub(r"^\s*```(?:python|py)?\s*\r?\n?", "", source, flags=re.IGNORECASE)
    cleaned = re.sub(r"\r?\n?\s*```\s*$", "", cleaned)
    return cleaned


def validate_python_source(source: str) -> str:
    """Validate Python syntax without executing the source."""
    cleaned = _strip_markdown_fences(source)
    if not cleaned.strip():
        raise ValueError("Python source cannot be empty.")

    ast.parse(cleaned)
    return cleaned.lstrip("\r\n").rstrip() + "\n"


def write_python_script(
    name: str | Path,
    source: str,
    output_dir: str | Path,
    *,
    overwrite: bool = True,
    executable: bool = False,
    shebang: str = "#!/usr/bin/env python3",
) -> Path:
    """Write syntactically valid Python source atomically."""
    raw_name = Path(str(name)).name.strip()
    if not raw_name or raw_name.startswith("."):
        raise ValueError("Use a valid non-hidden Python filename.")

    if not raw_name.endswith(".py"):
        raw_name = f"{raw_name}.py"

    if len(raw_name) <= 3:
        raise ValueError("Use a plain filename ending in .py")

    body = validate_python_source(source)

    if executable and shebang:
        lines = body.splitlines()
        if not lines or not lines[0].startswith("#!"):
            body = f"{shebang.rstrip()}\n{body}"

    target_dir = Path(output_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / raw_name

    if target.exists() and not overwrite:
        raise FileExistsError(f"Refusing to overwrite: {target}")

    fd, temporary_name = tempfile.mkstemp(
        prefix=".orion-",
        suffix=".tmp",
        dir=str(target_dir),
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())

        if target.exists() and not overwrite:
            raise FileExistsError(f"Refusing to overwrite: {target}")

        os.replace(temporary_name, target)

    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise

    if executable and os.name == "posix":
        target.chmod(target.stat().st_mode | 0o111)

    return target
