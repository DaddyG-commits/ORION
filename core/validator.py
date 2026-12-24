import ast
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

_FENCE_RE = re.compile(r"^```(?:python|go)?\s*\n|\n```\s*$", re.IGNORECASE)


def _strip_fences(source: str) -> str:
    cleaned = source.strip()
    if cleaned.startswith("```"):
        cleaned = _FENCE_RE.sub("", cleaned)
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
    return cleaned.strip()


class ComponentValidator:
    """Validates source and executes components in restricted Docker workers."""

    PYTHON_IMAGE = os.getenv("ORION_PYTHON_IMAGE", "python:3.12-slim")
    GO_IMAGE = os.getenv("ORION_GO_IMAGE", "golang:1.24-alpine")

    @staticmethod
    def _normalize_language(language: str) -> str:
        if not isinstance(language, str):
            raise ValueError("Unsupported component language.")
        lang = language.lower().strip()
        if lang not in {"python", "go"}:
            raise ValueError("Unsupported component language.")
        return lang

    def validate(self, language: str, source: str) -> str:
        lang = self._normalize_language(language)

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Generated source is empty.")

        cleaned = _strip_fences(source)
        if not cleaned:
            raise ValueError("Generated source is empty after fence cleanup.")

        if lang == "python":
            ast.parse(cleaned)
            return "syntax_validated"

        if not shutil.which("gofmt"):
            raise RuntimeError("gofmt is required to validate Go source.")

        proc = subprocess.run(
            ["gofmt"],
            input=cleaned,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(proc.stderr.strip() or "gofmt failed.")
        return "gofmt_validated"

    def _docker_base(self, image: str, source_path: Path, destination: str) -> list[str]:
        if not shutil.which("docker"):
            raise RuntimeError(
                "Docker CLI is required for isolated component execution."
            )

        resolved_source = Path(source_path).resolve()
        if not resolved_source.is_file():
            raise FileNotFoundError(resolved_source)

        src_str = str(resolved_source)
        if "," in src_str or "," in destination:
            raise ValueError("Mount paths cannot contain commas.")

        mount_spec = f"type=bind,src={src_str},dst={destination},readonly"

        return [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,size=64m",
            "--memory",
            "256m",
            "--cpus",
            "0.5",
            "--pids-limit",
            "64",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            "65534:65534",
            "--mount",
            mount_spec,
            image,
        ]

    def execute(
        self,
        language: str,
        source_path: Path,
        input_data: dict[str, Any] | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]:
        lang = self._normalize_language(language)
        resolved_source = Path(source_path).resolve()
        if not resolved_source.is_file():
            raise FileNotFoundError(resolved_source)

        timeout_sec = max(1, int(timeout))
        payload = json.dumps(
            input_data if isinstance(input_data, dict) else {},
            ensure_ascii=False,
            default=str,
        )

        if lang == "python":
            wrapper = (
                "import importlib.util,json,sys;"
                "s=importlib.util.spec_from_file_location('worker','/work/component.py');"
                "assert s is not None and s.loader is not None,'Invalid spec';"
                "m=importlib.util.module_from_spec(s);"
                "sys.modules['worker']=m;"
                "s.loader.exec_module(m);"
                "f=getattr(m,'run',None);"
                "assert callable(f),'Component must define run(input_data)';"
                "r=f(json.load(sys.stdin));"
                "assert isinstance(r,dict) and len(r)>0,'run() must return a non-empty dictionary';"
                "json.dump(r,sys.stdout,default=str)"
            )
            command = self._docker_base(
                self.PYTHON_IMAGE, resolved_source, "/work/component.py"
            ) + ["python", "-I", "-c", wrapper]

        else:
            go_cmd = (
                "set -e; "
                "export HOME=/tmp GOTOOLCHAIN=local GOPROXY=off "
                "GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache; "
                "go build -o /tmp/worker /work/component.go && /tmp/worker"
            )
            command = self._docker_base(
                self.GO_IMAGE, resolved_source, "/work/component.go"
            ) + ["sh", "-c", go_cmd]

        try:
            proc = subprocess.run(
                command,
                input=payload,
                text=True,
                capture_output=True,
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError(
                f"Component exceeded its {timeout_sec}-second limit."
            ) from None

        if proc.returncode != 0:
            detail = (proc.stderr or "").strip() or (proc.stdout or "").strip()
            raise RuntimeError(detail or "Component execution failed.")

        stdout_clean = (proc.stdout or "").strip()
        if not stdout_clean:
            raise RuntimeError("Component returned empty output.")

        try:
            result = json.loads(stdout_clean)
        except json.JSONDecodeError:
            raise RuntimeError(
                "Component did not return valid JSON."
            ) from None

        if not isinstance(result, dict) or not result:
            raise RuntimeError("Component output must be a non-empty JSON object.")

        return result
