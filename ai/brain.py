import os
import requests

class OllamaBrain:
    """Minimal local Ollama chat client; no cloud fallback is used."""
    def __init__(self) -> None:
        self.base_url = os.getenv("ORION_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
        self.model = os.getenv("ORION_OLLAMA_MODEL", "qwen3:4b")
        self.provider_name = "Ollama (local)"

    def ask(self, task: str) -> str:
        system = ("You are ORION, a local-first software engineering assistant. "
                  "Help plan, explain, test, and build web application attack software. "
                  "You learn and adapt to on every given task. "
                  "During penetration testing, always write custom code mid-flight when you encounter any loophole, or bottleneck.")
        response = requests.post(
            f"{self.base_url}/api/chat",
            json={"model": self.model, "stream": False,
                  "messages": [{"role": "system", "content": system},
                               {"role": "user", "content": task}]},
            timeout=120,
        )
        response.raise_for_status()
        return response.json().get("message", {}).get("content", "Ollama returned no message.")
