from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt
from engine import OrionEngine

console = Console()

BANNER = r'''
   ____  ____  ___ ___  _   _
  / __ \/ __ \/  _/ _ \| \ | |
 | |  | |  _/ / /| | | |  \| |
 | |__| | |  | | | |_| | |\  |
  \____/|_|  |___\___/|_| \_|
       MODULAR AI ENGINEERING
'''


def render_header(engine: OrionEngine) -> None:
    console.clear()
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(Panel(
        f"[bold green]ORION[/bold green]  •  local-first modular assistant\n"
        f"AI provider: [cyan]{engine.ai.provider_name}[/cyan]  |  "
        f"Model: [cyan]{engine.ai.model or 'not configured'}[/cyan]  |  "
        f"Modules: [cyan]{len(engine.registry.list_modules())}[/cyan]",
        border_style="cyan"
    ))


def main() -> None:
    engine = OrionEngine()
    while True:
        render_header(engine)
        table = Table(title="Command Center", show_header=False, box=None)
        table.add_row("[cyan]ask <task>[/cyan]", "Ask the local Ollama model")
        table.add_row("[cyan]modules[/cyan]", "List discovered modules")
        table.add_row("[cyan]scan[/cyan]", "Discover local ORION modules")
        table.add_row("[cyan]status[/cyan]", "Show runtime configuration")
        table.add_row("[cyan]help[/cyan]", "Show commands")
        table.add_row("[cyan]exit[/cyan]", "Quit ORION")
        console.print(table)

        command = Prompt.ask("\n[bold green]ORION>[/bold green]").strip()
        cmd_lower = command.lower()

        if cmd_lower in {"exit", "quit"}:
            break
        if cmd_lower == "help":
            console.print("Commands: ask <task>, modules, scan, status, help, exit")
        elif cmd_lower == "modules":
            modules = engine.registry.list_modules()
            if not modules:
                console.print("[yellow]No approved modules registered.[/yellow]")
            for item in modules:
                console.print(f" • {item['name']}  [{item['source']}]")
        elif cmd_lower == "scan":
            found = engine.discover_modules()
            console.print(f"[green]Discovered {len(found)} candidate module(s).[/green]")
            for item in found:
                console.print(f" • {item}")
        elif cmd_lower == "status":
            console.print(engine.status())
        elif cmd_lower == "ask" or cmd_lower.startswith("ask "):
            task = command[3:].strip()
            if not task:
                console.print("[yellow]Please provide a task after 'ask'.[/yellow]")
            else:
                try:
                    console.print(Panel(engine.ask(task), title="ORION AI", border_style="green"))
                except Exception as exc:
                    console.print(f"[red]AI request failed:[/red] {exc}")
        elif command:
            console.print("[yellow]Unknown command. Type help.[/yellow]")

        Prompt.ask("\n[dim]Press Enter to continue[/dim]", default="")


if __name__ == "__main__":
    main()
