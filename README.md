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

 ## Example overview (man nmap style)

This overview summarizes the main Nmap capabilities and options you will commonly encounter while using the wrapper. It is intended to give a broad, man-page-style orientation so you understand what each choice means and why you might use it.

- Target specification
  - Specify single hosts (192.0.2.1), hostnames (example.com), CIDR networks (192.0.2.0/24), ranges (192.0.2.1-254), or files containing targets (e.g., -iL targets.txt). You can mix formats; Nmap interprets targets in the order provided.

- Host discovery (host discovery / ping options)
  - Controls whether Nmap tries to determine if hosts are up before scanning. Common options include ping scan (-sn), skipping host discovery (--host-timeout and -Pn), or using ARP discovery on local networks. Skipping discovery (-Pn) forces Nmap to treat all targets as up.

- Scan techniques (port/probe selection)
  - TCP SYN scan (-sS): a fast, stealthy default when you have raw socket access (may require root).
  - TCP connect scan (-sT): uses OS connect() calls, works without special privileges but is generally noisier.
  - UDP scan (-sU): probes UDP ports; slower and more resource intensive.
  - ACK scan (-sA), NULL/FIN/Xmas scans (-sN/-sF/-sX): used for firewall/packet-filter mapping and evasive checks.
  - Other specialized scans exist (e.g., -sV for version detection combined with probes).

- Port selection
  - Common options include scanning the top N ports (--top-ports), specific ranges (e.g., -p 22,80,443 or -p 1-65535), or using fast mode (-F). Choosing fewer ports speeds up scans; however, comprehensive audits require larger ranges.

- Service/version detection
  - Version detection (-sV) probes open ports to identify running services and versions. This helps to map services to known vulnerabilities and is often combined with script scanning.

- OS detection
  - OS detection (-O) uses TCP/IP stack fingerprinting to guess the remote operating system. It works best with a variety of open/closed ports and may be less reliable behind firewalls or NAT.

- Nmap Scripting Engine (NSE)
  - NSE (-sC or --script) runs scripts to perform advanced checks: default scripts (-sC), safe scripts, vulnerability checks, brute force, or custom script selection (e.g., --script vuln,http-enum). Scripts greatly extend Nmap's functionality beyond simple port scans.

- Timing and performance
  - Timing templates (-T0 to -T5) adjust delays, retries, and parallelism. T0/T1 are the slowest and stealthiest; T4/T5 are fast but noisier. Timing affects accuracy and evasion of IDS/IPS.

- Firewall/IDS evasion and fragmenting
  - Options exist to evade detection (e.g., --mtu, -f for fragmenting, --data-length) or tailor probes to bypass poorly configured filters. Use responsibly; evasion techniques can trigger protections and may be illegal without authorization.

- Output formats
  - Save results in different formats: normal human-readable, XML (-oX), grepable (legacy -oG), and the machine-friendly Nmap script output. You can also save combined formats (e.g., -oA basename) to produce multiple files at once.

- Privileges and raw sockets
  - Certain scan types (e.g., SYN scan, OS detection) require raw sockets and thus root/administrator privileges. When running without privileges, Nmap falls back to connect scans and other supported methods.

- Verbosity and debugging
  - Increase verbosity (-v, -vv) to see more progress details; use --reason and --packet-trace for deeper debugging and to inspect probe/response behavior.

- Examples (short)
  - Quick TCP SYN scan of common ports with version detection: `nmap -sS -sV target`
  - Full TCP port scan and save output in all formats: `nmap -p- -T4 -oA result target`
  - Scan network without ping (treat all hosts as up): `nmap -Pn -p22,80,443 192.0.2.0/24`

- Responsible usage
  - Nmap is a powerful network reconnaissance tool. Only scan systems you own or are explicitly authorized to test. Misuse can be illegal and may cause disruptions.

This overview is intentionally broad — consult the full `man nmap` or `nmap --help` for exhaustive option lists and precise flag semantics. Use the wrapper to compose commands safely and to learn how these options combine in practice.

## Example overview (man nmap style)

This overview summarizes the main Nmap capabilities and options you will commonly encounter while using the wrapper. It is intended to give a broad, man-page-style orientation so you understand what each choice means and why you might use it.

- Target specification
  - Specify single hosts (192.0.2.1), hostnames (example.com), CIDR networks (192.0.2.0/24), ranges (192.0.2.1-254), or files containing targets (e.g., -iL targets.txt). You can mix formats; Nmap interprets targets in the order provided.

- Host discovery (host discovery / ping options)
  - Controls whether Nmap tries to determine if hosts are up before scanning. Common options include ping scan (-sn), skipping host discovery (--host-timeout and -Pn), or using ARP discovery on local networks. Skipping discovery (-Pn) forces Nmap to treat all targets as up.

- Scan techniques (port/probe selection)
  - TCP SYN scan (-sS): a fast, stealthy default when you have raw socket access (may require root).
  - TCP connect scan (-sT): uses OS connect() calls, works without special privileges but is generally noisier.
  - UDP scan (-sU): probes UDP ports; slower and more resource intensive.
  - ACK scan (-sA), NULL/FIN/Xmas scans (-sN/-sF/-sX): used for firewall/packet-filter mapping and evasive checks.
  - Other specialized scans exist (e.g., -sV for version detection combined with probes).

- Port selection
  - Common options include scanning the top N ports (--top-ports), specific ranges (e.g., -p 22,80,443 or -p 1-65535), or using fast mode (-F). Choosing fewer ports speeds up scans; however, comprehensive audits require larger ranges.

- Service/version detection
  - Version detection (-sV) probes open ports to identify running services and versions. This helps to map services to known vulnerabilities and is often combined with script scanning.

- OS detection
  - OS detection (-O) uses TCP/IP stack fingerprinting to guess the remote operating system. It works best with a variety of open/closed ports and may be less reliable behind firewalls or NAT.

- Nmap Scripting Engine (NSE)
  - NSE (-sC or --script) runs scripts to perform advanced checks: default scripts (-sC), safe scripts, vulnerability checks, brute force, or custom script selection (e.g., --script vuln,http-enum). Scripts greatly extend Nmap's functionality beyond simple port scans.

- Timing and performance
  - Timing templates (-T0 to -T5) adjust delays, retries, and parallelism. T0/T1 are the slowest and stealthiest; T4/T5 are fast but noisier. Timing affects accuracy and evasion of IDS/IPS.

- Firewall/IDS evasion and fragmenting
  - Options exist to evade detection (e.g., --mtu, -f for fragmenting, --data-length) or tailor probes to bypass poorly configured filters. Use responsibly; evasion techniques can trigger protections and may be illegal without authorization.

- Output formats
  - Save results in different formats: normal human-readable, XML (-oX), grepable (legacy -oG), and the machine-friendly Nmap script output. You can also save combined formats (e.g., -oA basename) to produce multiple files at once.

- Privileges and raw sockets
  - Certain scan types (e.g., SYN scan, OS detection) require raw sockets and thus root/administrator privileges. When running without privileges, Nmap falls back to connect scans and other supported methods.

- Verbosity and debugging
  - Increase verbosity (-v, -vv) to see more progress details; use --reason and --packet-trace for deeper debugging and to inspect probe/response behavior.

- Examples (short)
  - Quick TCP SYN scan of common ports with version detection: `nmap -sS -sV target`
  - Full TCP port scan and save output in all formats: `nmap -p- -T4 -oA result target`
  - Scan network without ping (treat all hosts as up): `nmap -Pn -p22,80,443 192.0.2.0/24`

- Responsible usage
  - Nmap is a powerful network reconnaissance tool. Only scan systems you own or are explicitly authorized to test. Misuse can be illegal and may cause disruptions.

This overview is intentionally broad — consult the full `man nmap` or `nmap --help` for exhaustive option lists and precise flag semantics. Use the wrapper to compose commands safely and to learn how these options combine in practice.

## Notes

- Use this tool responsibly and only on systems you are authorized to test.
- Some scan methods may require elevated privileges.
- Always confirm the target before running a scan.
- This tool is intended for learning, testing, and authorized security assessment work.
