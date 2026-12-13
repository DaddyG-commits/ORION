import os
import re
import subprocess
import tempfile
from pathlib import Path


def _strip_markdown_fences(source: str) -> str:
    cleaned = re.sub(r"^\s*```(?:go|golang)?\s*\r?\n?", "", source, flags=re.IGNORECASE)
    cleaned = re.sub(r"\r?\n?\s*```\s*$", "", cleaned)
    return cleaned


def validate_go_source(source: str, *, timeout: float = 15.0) -> str:
    """Format and validate Go syntax with gofmt; does not execute code."""
    cleaned = _strip_markdown_fences(source)
    if not cleaned.strip():
        raise ValueError("Go source cannot be empty.")

    try:
        proc = subprocess.run(
            ["gofmt"],
            input=cleaned,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise RuntimeError("gofmt is not installed or is not on PATH.") from None
    except subprocess.TimeoutExpired:
        raise TimeoutError("gofmt validation timed out.") from None

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise ValueError(detail or "gofmt rejected source.")

    return proc.stdout


def write_go_source(
    name: str | Path,
    source: str,
    output_dir: str | Path,
    *,
    overwrite: bool = True,
    executable: bool = False,
    use_gofmt_output: bool = True,
    timeout: float = 15.0,
) -> Path:
    """Write formatted Go source atomically."""
    raw_name = Path(str(name)).name.strip()
    if not raw_name or raw_name.startswith("."):
        raise ValueError("Use a valid non-hidden Go filename.")

    if not raw_name.endswith(".go"):
        raw_name = f"{raw_name}.go"

    if len(raw_name) <= 3:
        raise ValueError("Use a plain filename ending in .go")

    formatted = validate_go_source(source, timeout=timeout)
    cleaned_source = _strip_markdown_fences(source)
    content = formatted if use_gofmt_output else cleaned_source.rstrip() + "\n"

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
            handle.write(content)
            if not content.endswith("\n"):
                handle.write("\n")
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
