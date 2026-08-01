#\!/usr/bin/env python3
"""Interactive Nmap CLI wrapper using only Python standard library."""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Sequence, Tuple


TOOL_NAME = "scan freely"
HOST_DISCOVERY_OPTIONS = [
    ("-Pn", "Skip host discovery and treat the host as online"),
    ("-sn", "Ping scan only; do not perform port scan"),
    ("-PR", "ARP discovery on local networks"),
]
SCAN_TECHNIQUE_OPTIONS = [
    ("-sS", "TCP SYN scan (default for root)"),
    ("-sT", "TCP connect scan"),
    ("-sU", "UDP scan"),
    ("-sA", "TCP ACK scan"),
    ("-sN", "TCP null scan"),
]
PORT_OPTIONS = [
    ("fast", "Fast scan (top 100 ports)"),
    ("all", "Scan all 65535 ports"),
    ("custom", "Specify a custom port range/list"),
    ("none", "Leave default Nmap port selection"),
]
SERVICE_OPTIONS = [
    ("-sV", "Service/version detection"),
    ("-O", "OS detection"),
    ("-A", "Aggressive scan (OS + version + scripts + traceroute)"),
]
SCRIPT_OPTIONS = [
    ("none", "No extra scripts"),
    ("default", "Run default safe scripts (-sC)"),
    ("vuln", "Run vulnerability scripts"),
    ("safe", "Run safe scripts"),
    ("custom", "Provide a custom script category or path"),
]
TIMING_OPTIONS = [
    ("-T0", "Paranoid"),
    ("-T1", "Sneaky"),
    ("-T2", "Polite"),
    ("-T3", "Normal"),
    ("-T4", "Aggressive"),
    ("-T5", "Insane"),
]
OUTPUT_OPTIONS = {
    "1": ("-oN", "Normal output"),
    "2": ("-oX", "XML output"),
    "3": ("-oG", "Grepable output"),
    "4": ("-oA", "All formats (.nmap, .xml, .gnmap)"),
}


def print_banner() -> None:
    """Show a simple terminal banner."""
    print("\n========================================")
    print("   Interactive Nmap CLI Wrapper")
    print("========================================")
    print("Type 'scan' to start, 'help' for commands, or 'exit' to quit.\n")


def print_help() -> None:
    """Display available commands."""
    print("Commands:")
    print("  scan   - Start the interactive scan wizard")
    print("  help   - Show this help")
    print("  exit   - Quit the program")


def prompt_target() -> str:
    """Prompt for target IP, hostname, subnet, or a file containing targets."""
    while True:
        target = input("Enter target IP, hostname, subnet, or target file path: ").strip()
        if target:
            return target
        print("Target cannot be empty.")


def build_target_args(target: str) -> List[str]:
    """Use -iL when the target is a local file containing hosts."""
    target_path = Path(target).expanduser()
    if target_path.exists() and target_path.is_file():
        return ["-iL", str(target_path)]
    return [target]


def prompt_multi_choice(title: str, options: Sequence[Tuple[str, str]], allow_empty: bool = True) -> List[str]:
    """Prompt the user to choose one or more flags from a menu."""
    print(f"\n{title}")
    for index, (flag, description) in enumerate(options, start=1):
        print(f"  {index}) {flag} - {description}")
    if allow_empty:
        print("  0) None")

    while True:
        selection = input("Enter your choices (comma-separated, e.g. 1,3): ").strip()
        if not selection:
            if allow_empty:
                return []
            print("Selection cannot be empty.")
            continue
        if selection == "0":
            return []

        selected_flags: List[str] = []
        valid = True
        for part in selection.split(","):
            token = part.strip()
            if not token.isdigit():
                valid = False
                break
            index = int(token)
            if index < 1 or index > len(options):
                valid = False
                break
            selected_flags.append(options[index - 1][0])

        if not valid:
            print("Invalid input. Use numbers like 1,3 or 0 for none.")
            continue
        return selected_flags


def prompt_port_choice() -> List[str]:
    """Prompt for port selection flags."""
    selected = prompt_multi_choice("Port specification", PORT_OPTIONS, allow_empty=False)
    flags: List[str] = []
    if not selected:
        return flags

    if "fast" in selected:
        flags.extend(["-F"])
    if "all" in selected:
        flags.extend(["-p-"])
    if "custom" in selected:
        while True:
            port_value = input("Enter custom port range/list (for example 22,80,443 or 1-1000): ").strip()
            if port_value:
                flags.extend(["-p", port_value])
                break
            print("Port range cannot be empty.")
    return flags


def prompt_script_choice() -> List[str]:
    """Prompt for script scan settings."""
    selection = prompt_multi_choice("Script scan", SCRIPT_OPTIONS, allow_empty=True)
    flags: List[str] = []
    if not selection:
        return flags
    if "default" in selection:
        flags.append("-sC")
    if "vuln" in selection:
        flags.extend(["--script", "vuln"])
    if "safe" in selection:
        flags.extend(["--script", "safe"])
    if "custom" in selection:
        custom_script = input("Enter a custom Nmap script expression (for example 'http*' or 'vuln,auth'): ").strip()
        if custom_script:
            flags.extend(["--script", custom_script])
    return flags


def prompt_timing_choice() -> str:
    """Prompt for the Nmap timing template."""
    selection = prompt_multi_choice("Timing and performance", TIMING_OPTIONS, allow_empty=True)
    return selection[0] if selection else ""


def prompt_output_choice() -> List[str]:
    """Prompt for output format and file name."""
    save_answer = input("Save output to a file? [y/n]: ").strip().lower()
    if save_answer not in {"y", "yes"}:
        return []

    print("\nOutput format")
    for number, (flag, description) in OUTPUT_OPTIONS.items():
        print(f"  {number}) {flag} - {description}")

    while True:
        choice = input("Select an output format [1-4]: ").strip()
        if choice not in OUTPUT_OPTIONS:
            print("Invalid format selection.")
            continue
        flag, _desc = OUTPUT_OPTIONS[choice]
        filename = input("Enter output filename: ").strip()
        if not filename:
            print("Filename cannot be empty.")
            continue
        return [flag, filename]


def requires_sudo(scan_flags: Sequence[str]) -> bool:
    """Return True when the selected scan flags need root privileges."""
    privileged_flags = {"-sS", "-sA", "-sN", "-sF", "-sI", "-sM", "-O", "-b"}
    return any(flag in privileged_flags for flag in scan_flags)


def build_nmap_command(
    target: str,
    host_flags: Sequence[str],
    scan_flags: Sequence[str],
    port_flags: Sequence[str],
    detection_flags: Sequence[str],
    script_flags: Sequence[str],
    timing_flag: str,
    output_flags: Sequence[str],
) -> List[str]:
    """Build the full Nmap command with the chosen options."""
    command: List[str] = ["nmap"]
    command.extend(host_flags)
    command.extend(scan_flags)
    command.extend(port_flags)
    command.extend(detection_flags)
    command.extend(script_flags)
    if timing_flag:
        command.append(timing_flag)
    command.extend(output_flags)
    command.extend(build_target_args(target))
    return command


def run_nmap(command: Sequence[str]) -> int:
    """Execute the Nmap command using sudo when required."""
    resolved_command = list(command)
    if requires_sudo(resolved_command[1:]) and os.geteuid() != 0:
        if shutil.which("sudo"):
            resolved_command = ["sudo", *resolved_command]
        else:
            raise RuntimeError("This scan requires root privileges, but sudo is not available.")

    try:
        print("\nExecuting command...")
        completed = subprocess.run(resolved_command, check=False)
    except FileNotFoundError as exc:
        raise RuntimeError("Nmap is not installed or not found in PATH.") from exc
    return int(completed.returncode)


def perform_scan() -> None:
    """Run the interactive launch sequence for a single scan."""
    target = prompt_target()
    host_flags = prompt_multi_choice("Host discovery", HOST_DISCOVERY_OPTIONS)
    scan_flags = prompt_multi_choice("Scan techniques", SCAN_TECHNIQUE_OPTIONS)
    port_flags = prompt_port_choice()
    detection_flags = prompt_multi_choice("Service/version and OS detection", SERVICE_OPTIONS)
    script_flags = prompt_script_choice()
    timing_flag = prompt_timing_choice()
    output_flags = prompt_output_choice()

    command = build_nmap_command(
        target,
        host_flags,
        scan_flags,
        port_flags,
        detection_flags,
        script_flags,
        timing_flag,
        output_flags,
    )
    print("\nPrepared command:")
    print(shlex.join(command))

    if requires_sudo(command[1:]):
        if os.geteuid() != 0:
            print("This scan requires elevated privileges. The wrapper will use sudo when available.")
        else:
            print("Running with elevated privileges.")

    try:
        exit_code = run_nmap(command)
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
        return
    except RuntimeError as exc:
        print(f"Error: {exc}")
        return

    if exit_code == 0:
        print("Nmap completed successfully.")
    else:
        print(f"Nmap exited with code {exit_code}.")


def main() -> int:
    """Run the interactive shell."""
    print_banner()
    while True:
        try:
            entry = input("scan freely > ").strip().lower()
        except KeyboardInterrupt:
            print("\nInterrupted. Type 'exit' or 'quit' to leave, or 'scan' to start again.")
            continue

        if entry in {"exit", "quit"}:
            print("Goodbye. Stay safe\!")
            break
        if entry in {"help", "?"}:
            print_help()
            continue
        if entry in {"scan", "run"}:
            perform_scan()
            continue
        if not entry:
            continue

        print(f"Unknown command: {entry}. Type 'help' for assistance.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
