#!/usr/bin/env python3
"""Rich interactive Nmap wrapper for persistent scanning sessions."""

import shlex
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.rule import Rule
from rich.table import Table
from rich.text import Text


TOOL_NAME = "scan freely"
SCAN_OPTIONS = [
    {"flag": "-sV", "name": "Service Version", "description": "Detect service versions on open ports."},
    {"flag": "-O", "name": "OS Detection", "description": "Attempt to identify the target operating system."},
    {"flag": "-Pn", "name": "Skip Ping", "description": "Treat the host as online even if ping is blocked."},
    {"flag": "-sC", "name": "Default Scripts", "description": "Run safe Nmap scripts for basic enumeration."},
    {"flag": "-p", "name": "Custom Port Range", "description": "Scan a specific range or list of ports using -p."},
]

SAVE_OPTIONS = {
    "1": ("-oN", "Normal output"),
    "2": ("-oX", "XML output"),
    "3": ("-oG", "Grepable output"),
    "4": ("-oA", "All formats (.nmap, .xml, .gnmap)"),
}

console = Console()


def clear_screen() -> None:
    """Clear the terminal screen."""
    console.clear()


def show_banner() -> None:
    """Display the ASCII art banner for the interactive shell."""
    banner = Text(
        r"""
   _____                     _____                  
  / ____|                   / ____|                 
 | (___   ___  __ _ _ __   | (___   ___ _ ____   ___ 
  \___ \ / _ \/ _` | '_ \   \___ \ / _ \ '__\ \ / / |
  ____) |  __/ (_| | | | |  ____) |  __/ |   \ V /| |
 |_____/ \___|\__,_|_| |_| |_____/ \___|_|    \_/ |_|""",
        style="bold cyan",
    )
    console.print(Panel(banner, title=f"[bold green]{TOOL_NAME}[/bold green]", expand=False))
    console.print(
        "[bold]Type [cyan]scan[/cyan] to start a new scan, [cyan]help[/cyan] for commands, or [cyan]exit[/cyan] to quit.[/bold]"
    )


def show_help() -> None:
    """Display available shell commands."""
    help_text = (
        "[bold]Available commands:[/bold]\n"
        "  [cyan]scan[/cyan] or [cyan]scan serv[/cyan]  - Start a new Nmap scan session.\n"
        "  [cyan]help[/cyan]  - Show this help text.\n"
        "  [cyan]exit[/cyan]  - Quit the application.\n"
        "  [cyan]quit[/cyan]  - Alias for exit.\n"
    )
    console.print(Panel(help_text, title="Help", border_style="blue"))


def prompt_target() -> str:
    """Prompt for the target IP or hostname."""
    while True:
        target = Prompt.ask("Enter target IP or hostname").strip()
        if target:
            return target
        console.print("[red]Target cannot be empty. Please enter a valid IP or hostname.[/red]")


def validate_port_range(port_range: str) -> bool:
    """Validate the custom Nmap port range syntax."""
    if not port_range:
        return False

    if "," in port_range:
        parts = port_range.split(",")
        return all(part.isdigit() and 1 <= int(part) <= 65535 for part in parts)

    if "-" in port_range:
        parts = port_range.split("-")
        if len(parts) != 2:
            return False
        start, end = parts
        if not (start.isdigit() and end.isdigit()):
            return False
        return 1 <= int(start) <= int(end) <= 65535

    return False


def prompt_scan_options() -> List[str]:
    """Prompt for Nmap scan options and return selected flags."""
    console.print("\n[bold]Nmap option menu:[/bold]")
    for index, option in enumerate(SCAN_OPTIONS, start=1):
        console.print(
            f"  [cyan]{index}[/cyan]) [bold]{option['flag']}[/bold] - {option['name']}\n"
            f"     {option['description']}"
        )
    console.print("  [cyan]0[/cyan]) No extra options\n")

    while True:
        selection = Prompt.ask("Enter your choices (comma-separated, e.g. 1,2)").strip()
        if not selection:
            console.print("[red]Selection cannot be empty. Enter 0 for none or choose options.[/red]")
            continue

        if selection == "0":
            return []

        selected_flags: List[str] = []
        valid = True
        for part in selection.split(","):
            part = part.strip()
            if not part.isdigit():
                valid = False
                break
            index = int(part)
            if index < 1 or index > len(SCAN_OPTIONS):
                valid = False
                break
            selected_flags.append(SCAN_OPTIONS[index - 1]["flag"])

        if not valid:
            console.print("[red]Invalid input. Use numbers like 1,2 or 0 for no options.[/red]")
            continue

        unique_flags = []
        for flag in selected_flags:
            if flag not in unique_flags:
                unique_flags.append(flag)

        if "-p" in unique_flags:
            while True:
                port_range = Prompt.ask("Enter port range (e.g. 1-1000 or 80,443)").strip()
                if validate_port_range(port_range):
                    break
                console.print("[red]Invalid port range format. Use '1-1000' or '80,443'.[/red]")

            processed_flags: List[str] = []
            for flag in unique_flags:
                if flag == "-p":
                    processed_flags.extend(["-p", port_range])
                else:
                    processed_flags.append(flag)
            return processed_flags

        return unique_flags


def prompt_output_save() -> Tuple[List[str], Optional[str], bool, Optional[str]]:
    """Ask whether the user wants to save scan output and return save flags."""
    save_answer = Prompt.ask("Save raw Nmap output to a file?", choices=["y", "n"], default="n")
    if save_answer.lower() != "y":
        return [], None, True, None

    console.print("\n[bold]Output save format options:[/bold]")
    for number, (flag, description) in SAVE_OPTIONS.items():
        console.print(f"  [cyan]{number}[/cyan]) [bold]{flag}[/bold] - {description}")

    while True:
        choice = Prompt.ask("Select output format", choices=["1", "2", "3", "4"], default="1")
        flag, _description = SAVE_OPTIONS[choice]

        if flag == "-oA":
            basename = Prompt.ask("Enter base filename (no extension)").strip()
            if basename:
                return [flag, basename], f"{basename}.xml", False, f"{basename}.xml"
            console.print("[red]Filename base cannot be empty.[/red]")
            continue

        filename = Prompt.ask("Enter output filename").strip()
        if not filename:
            console.print("[red]Filename cannot be empty.[/red]")
            continue

        if flag == "-oX":
            return [flag, filename], filename, False, filename

        return [flag, filename], filename, True, None


def build_nmap_command(target: str, scan_flags: List[str], save_flags: List[str], xml_to_stdout: bool) -> List[str]:
    """Build the full Nmap command with selected options."""
    command = ["nmap"]
    if xml_to_stdout:
        command.extend(["-oX", "-"])
    command.extend(scan_flags)
    command.extend(save_flags)
    command.append(target)
    return command


def run_nmap(command: List[str]) -> str:
    """Run Nmap and return XML output."""
    try:
        with console.status("[bold green]Scanning in progress...[/bold green]", spinner="dots"):
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=True,
            )
    except FileNotFoundError:
        raise RuntimeError("Nmap is not installed or not found in PATH.")
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() or exc.stdout.strip()
        raise RuntimeError(f"Nmap failed: {stderr}")
    return result.stdout


def parse_nmap_xml(xml_data: str) -> Dict[str, object]:
    """Parse Nmap XML output and extract host, ports, OS, and scripts."""
    result: Dict[str, object] = {
        "target": "Unknown",
        "status": "Unknown",
        "ports": [],
        "os_matches": [],
        "host_scripts": [],
        "port_scripts": [],
    }

    if not xml_data.strip():
        return result

    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError:
        return result

    host = root.find("host")
    if host is None:
        return result

    status_el = host.find("status")
    if status_el is not None:
        result["status"] = status_el.get("state", "Unknown").title()

    for addr in host.findall("address"):
        if addr.get("addrtype") == "ipv4":
            result["target"] = addr.get("addr", "Unknown")
            break
        if result["target"] == "Unknown":
            result["target"] = addr.get("addr", "Unknown")

    hostname_el = host.find("hostnames/hostname")
    if result["target"] == "Unknown" and hostname_el is not None:
        result["target"] = hostname_el.get("name", "Unknown")

    ports_el = host.find("ports")
    if ports_el is not None:
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None:
                continue
            state = state_el.get("state", "unknown")
            if state != "open":
                continue

            port_id = port_el.get("portid", "?")
            proto = port_el.get("protocol", "tcp")
            service_el = port_el.find("service")
            service_name = service_el.get("name", "unknown") if service_el is not None else "unknown"

            version_parts: List[str] = []
            if service_el is not None:
                for key in ("product", "version", "extrainfo", "tunnel"):
                    value = service_el.get(key)
                    if value:
                        version_parts.append(value)

            version = " ".join(version_parts).strip() or "N/A"
            result["ports"].append((f"{port_id}/{proto}", state, service_name, version))

            for script_el in port_el.findall("script"):
                script_id = script_el.get("id", "unknown")
                script_output = script_el.get("output", "")
                result["port_scripts"].append((f"{port_id}/{proto}", script_id, script_output))

    os_el = host.find("os")
    if os_el is not None:
        for match in os_el.findall("osmatch"):
            name = match.get("name")
            accuracy = match.get("accuracy")
            if name:
                result["os_matches"].append((name, accuracy or "0"))

    hostscript_el = host.find("hostscript")
    if hostscript_el is not None:
        for script_el in hostscript_el.findall("script"):
            script_id = script_el.get("id", "unknown")
            script_output = script_el.get("output", "")
            result["host_scripts"].append((script_id, script_output))

    return result


def display_results(
    target: str,
    status: str,
    ports: List[Tuple[str, str, str, str]],
    os_matches: List[Tuple[str, str]],
    host_scripts: List[Tuple[str, str]],
    port_scripts: List[Tuple[str, str, str]],
) -> None:
    """Render the scan results in a formatted Rich output."""
    console.print(Rule(f"Scan Results for {target}"))
    console.print(f"[bold]Host status:[/bold] {status}\n")

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Port", style="cyan", no_wrap=True)
    table.add_column("State", style="green")
    table.add_column("Service", style="yellow")
    table.add_column("Version", style="white")

    if ports:
        for port_id, state, service_name, version in ports:
            table.add_row(port_id, state, service_name, version)
        console.print(table)
    else:
        console.print("[bold yellow]No open ports detected.[/bold yellow]")

    console.print()

    if os_matches:
        os_panel = Panel(
            "\n".join(f"{name} ({accuracy}% accuracy)" for name, accuracy in os_matches[:3]),
            title="OS Detection",
            border_style="blue",
        )
        console.print(os_panel)
    else:
        console.print("[dim]OS detection was not requested or no OS match was found.[/dim]")

    if host_scripts or port_scripts:
        console.print()
        console.print("[bold]Script results:[/bold]")
        if host_scripts:
            for script_id, output in host_scripts:
                console.print(f"[bold]{script_id}[/bold]: {output}")
        if port_scripts:
            for port_id, script_id, output in port_scripts:
                console.print(f"[bold]{port_id} {script_id}[/bold]: {output}")
    else:
        console.print("[dim]No script results were returned.[/dim]")

    console.print()
    count_open = len(ports)
    console.print(
        Panel(
            f"Found [bold]{count_open}[/bold] open port{'' if count_open == 1 else 's'}. Ensure unnecessary services are disabled.",
            title="Exposure Summary",
            border_style="red",
        )
    )


def perform_scan() -> None:
    """Run a single scan workflow inside the interactive shell."""
    target = prompt_target()
    scan_flags = prompt_scan_options()
    save_flags, save_file, xml_to_stdout, xml_file = prompt_output_save()
    command = build_nmap_command(target, scan_flags, save_flags, xml_to_stdout)

    display_command = shlex.join(command)
    if save_file and save_flags and save_flags[0] != "-oX" and xml_to_stdout:
        visible_flags = scan_flags + save_flags + [target]
        display_command = f"nmap {' '.join(visible_flags)} (with -oX - internally for parsing)"

    console.print()
    console.print(Panel(f"[bold]Running:[/bold] {display_command}", title="Nmap Command", border_style="green"))

    try:
        xml_output = run_nmap(command)
    except KeyboardInterrupt:
        console.print("\n[red]Scan cancelled by user.[/red]")
        return
    except RuntimeError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return

    if save_file:
        console.print(f"[green]Saved raw output to:[/green] {save_file}")

    if xml_file:
        try:
            xml_output = Path(xml_file).read_text()
        except Exception as exc:
            console.print(f"[red]Failed to read saved XML file:[/red] {exc}")
            xml_output = ""

    parsed = parse_nmap_xml(xml_output)
    display_results(
        parsed["target"],
        parsed["status"],
        parsed["ports"],
        parsed["os_matches"],
        parsed["host_scripts"],
        parsed["port_scripts"],
    )


def main() -> int:
    """Run the persistent interactive scan freely shell."""
    clear_screen()
    show_banner()

    while True:
        try:
            command = Prompt.ask(f"[bold cyan]{TOOL_NAME}[/bold cyan] >").strip().lower()
        except KeyboardInterrupt:
            console.print("\n[red]Interrupted. Type 'exit' or 'quit' to leave, or 'scan' to start again.[/red]")
            continue

        if command in {"exit", "quit"}:
            console.print("[bold green]Goodbye. Stay safe![/bold green]")
            break
        if command in {"help", "?"}:
            show_help()
            continue
        if command in {"scan", "scan serv", "run"}:
            perform_scan()
            continue
        if not command:
            continue

        console.print(f"[red]Unknown command:[/red] {command}. Type [bold]help[/bold] for assistance.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
