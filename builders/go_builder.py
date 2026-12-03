from pathlib import Path
import os
import subprocess


def validate_go_source(source: str, *, timeout: float = 15.0) -> str:
    """Validate and format Go source with gofmt; does not compile or execute it."""
    proc = subprocess.run(
        ["gofmt"],
        input=source,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "gofmt rejected source"
        raise ValueError(detail)
    return proc.stdout


def write_go_source(
    name: str,
    source: str,
    output_dir: Path,
    *,
    overwrite: bool = False,
    executable: bool = True,
    use_gofmt_output: bool = True,
    timeout: float = 15.0,
) -> Path:
    """Validate Go source with gofmt and write it; optionally set +x on POSIX."""
    if (
        not name.endswith(".go")
        or len(name) <= 3
        or Path(name).name != name
        or name.startswith(".")
    ):
        raise ValueError("Use a plain filename ending in .go")

    formatted = validate_go_source(source, timeout=timeout)
    content = formatted if use_gofmt_output else source.rstrip() + "\n"
    if not content.endswith("\n"):
        content += "\n"

    target_dir = output_dir.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / name

    mode = "w" if overwrite else "x"
    try:
        with target.open(mode, encoding="utf-8") as fh:
            fh.write(content)
    except FileExistsError:
        raise FileExistsError(f"Refusing to overwrite existing file: {target}") from None

    if executable and os.name == "posix":
        current_mode = target.stat().st_mode & 0o777
        # Grant read + execute across user, group, and other while keeping write bits within umask bounds
        target.chmod(current_mode | 0o555)

    return target
