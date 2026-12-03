from pathlib import Path
import ast
import os


def write_python_script(
    name: str,
    source: str,
    output_dir: Path,
    *,
    overwrite: bool = False,
    executable: bool = True,
    shebang: str = "#!/usr/bin/env python3",
) -> Path:
    """Write syntactically valid Python source; optionally add a shebang and +x permissions."""
    if not name.endswith(".py") or len(name) <= 3 or Path(name).name != name or name.startswith("."):
        raise ValueError("Use a plain filename ending in .py")

    ast.parse(source)

    body = source.lstrip("\r\n").rstrip() + "\n"
    if executable and shebang:
        lines = body.splitlines()
        if not lines or not lines[0].startswith("#!"):
            body = f"{shebang.rstrip()}\n{body}"

    target_dir = output_dir.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / name

    mode = "w" if overwrite else "x"
    try:
        with target.open(mode, encoding="utf-8") as fh:
            fh.write(body)
    except FileExistsError:
        raise FileExistsError(f"Refusing to overwrite existing file: {target}") from None

    if executable and os.name == "posix":
        current_mode = target.stat().st_mode & 0o777
        # Grant read + execute across user, group, and other while keeping write bits within umask bounds
        target.chmod(current_mode | 0o555)

    return target
