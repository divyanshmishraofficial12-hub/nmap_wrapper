# Scan freely 🚀

**Scan freely** is an interactive, persistent Command Line Interface (CLI) wrapper for Nmap built entirely in Python. Inspired by consoles like `msfconsole`, it provides an elegant hacker-centric UI powered by the `rich` library to simplify network reconnaissance, scanning, and auditing.

Instead of parsing raw terminal walls of text, **Scan freely** translates complex Nmap scan outputs into clean, human-readable tables and summaries, making network analysis faster and more intuitive.

---

## 🔥 Key Features

* **Persistent Interactive Shell:** Run continuous scans without the tool exiting (`Scan freely > ` prompt loop).
* **Granular Port Control:** Choose between Fast Scans (`-F`), Default Scans, Aggressive All-Port Scans (`-p-`), or define custom port ranges manually.
* **Advanced Menu Options:** Seamlessly combine multiple heavy-hitting Nmap flags with clear 1-line explanations:
    * `-sV` (Service Version Detection)
    * `-O` (OS Detection)
    * `-Pn` (Skip Ping Detection)
    * `-sS` (TCP SYN Stealth Scanning)
    * `-sU` (UDP Scan)
    * `-A` (Aggressive Scan Engine)
    * `--script vuln` (Nmap Vulnerability Script Engine)
* **Beautiful Terminal UI:** Built-in custom ASCII art banner, intuitive menus, colorful data displays, and real-time status loading spinners.
* **Robust Data Parsing:** Processes Nmap output cleanly, isolating host statuses, open ports, software versions, and script results into well-formatted `rich` tables.

---

## 🛠️ Requirements & Installation

### Prerequisites
Make sure you have `nmap` and `python3` installed on your machine.
```bash
sudo apt update && sudo apt install nmap python3 python3-pip -y
