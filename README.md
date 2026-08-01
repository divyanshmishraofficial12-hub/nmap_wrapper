# Nmap Interactive CLI Wrapper

This project is a Python-based command-line tool that wraps Nmap in a simple, guided workflow.
It is designed for users who want to build and run Nmap scans interactively without manually remembering every flag or option.

## What this tool does

The wrapper asks you for the details of the scan step by step, then builds the final Nmap command for you and runs it.
It covers the most common categories from Nmap usage, including:

- Target selection, such as IP addresses, hostnames, subnets, or target files
- Host discovery choices like skipping ping or using ARP discovery
- Scan technique selection, including TCP SYN, TCP connect, UDP, ACK, and null scans
- Port selection, including fast scans, all ports, and custom ranges
- Service/version detection and OS detection
- Script scanning with default, safe, vulnerability, or custom script options
- Timing templates from T0 to T5
- Output file options for saving scan results in different formats
- Privilege awareness for scans that may require sudo

## How it works

When you launch the tool, it presents a small interactive menu.
You choose the options you want, the script builds the corresponding Nmap command, shows it to you, and then executes it.
This makes it easier to explore Nmap features without needing to memorize complex syntax.

## Run the tool

From the project directory, run:

```bash
python3 nmap_wrapper.py
```

## Example workflow

1. Enter a target such as an IP address or hostname.
2. Choose host discovery options.
3. Pick a scan technique.
4. Select ports to scan.
5. Enable version, OS, or script detection if needed.
6. Choose a timing template.
7. Decide whether to save the output to a file.
8. Review the final command and execute it.

## Notes

- Use this tool responsibly and only on systems you are authorized to test.
- Some scan methods may require elevated privileges.
- Always confirm the target before running a scan.
- This tool is intended for learning, testing, and authorized security assessment work.
