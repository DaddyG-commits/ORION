# ORION

Modular AI Engineering Platform — local-first, powered by Ollama.

## Initial scaffold

ORION is a standalone Python application with a Rich terminal interface, a local Ollama chat client, a module registry, constrained local module loading, and adapter placeholders for BruteDog and NEXUS.

## Requirements

- Python 3.10+
- Ollama installed and running
- Go toolchain only for Go source validation

## Setup (Ubuntu / WSL)

    cd ORION
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    pip install -r requirements.txt
    cp .env.example .env
    ollama pull qwen3:4b
    python main.py

Set ORION_OLLAMA_MODEL to another locally installed model if needed. Default endpoint: http://127.0.0.1:11434.

## Commands

- ask <task> — ask the local Ollama model
- modules — list registered modules
- scan — discover local candidates; does not approve them
- status — show runtime configuration
- help / exit

## Layout

- main.py — terminal interface
- engine.py — orchestration
- ai/brain.py — Ollama API client
- core/ — registry and loader
- bridges/ — BruteDog and NEXUS adapter foundations
- builders/ — Python and Go source writers/validators
- modules/ — reviewed ORION-compatible modules

## Trust boundaries

Discovery is not approval. Modules require explicit registry approval before loading. Python imports execute top-level code: the loader is not a security sandbox. Do not load untrusted modules in the ORION process. Generated code is written for review and is not automatically executed. Use isolated containers or VMs with restricted permissions to test third-party code. Review source licenses and dependencies before reuse.

## Roadmap

1. Stabilize terminal UI and configuration.
2. Add AI task planning and provider health checks.
3. Define a versioned module contract and adapter tests.
4. Inspect BruteDog and NEXUS repositories before implementing adapters.
5. Add isolated workers for approved third-party modules.
6. Add reviewed Python/Go generation workflows and tests.
7. Add CI, packaging, and releases.

License: not yet selected.