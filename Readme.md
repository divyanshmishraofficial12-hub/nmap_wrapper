# Scan freely 🚀

**Scan freely** is an interactive, persistent Command Line Interface (CLI) wrapper for Nmap built entirely in Python. Inspired by consoles like `msfconsole`, it provides an elegant hacker-centric UI powered by the `rich` library to simplify network reconnaissance, scanning, and auditing.

Instead of parsing raw terminal walls of text, **Scan freely** translates complex Nmap scan outputs into clean, human-readable tables and summaries, making network analysis faster and more intuitive.

---

## 🔥 Key Features

* **Persistent Interactive Shell:** Run continuous scans without the tool exiting (`Scan freely > ` prompt loop).
* **Granular Port Control:** Choose between Fast Scans (`-F`), Default Scans, Aggressive All-Port Scans (`-p-`), or define custom port ranges manually.
* **Advanced Menu Options:** Seamlessly combine multiple heavy-hitting Nmap flags with clear 1-line explanations.
* **Beautiful Terminal UI:** Built-in custom ASCII art banner, intuitive menus, colorful data displays, and real-time status loading spinners.
* **Robust Data Parsing:** Processes Nmap output cleanly, isolating host statuses, open ports, software versions, and script results into well-formatted `rich` tables.

---

## 🛠️ Requirements & Installation

### Prerequisites
Make sure you have `nmap` and `python3` installed on your machine.
bash
sudo apt update && sudo apt install nmap python3 python3-pip -y

Here is a brief look at how **Scan freely** simplifies network reconnaissance:

**1. Launch & UI**
Run the tool with `sudo python3 nmap_wrapper.py` to unlock advanced Nmap features. The interface loads into a persistent interactive shell.

<img width="1920" height="922" alt="Screenshot_2026-06-25_15_39_08" src="https://github.com/user-attachments/assets/fe8dd13f-4593-4f25-9644-53275944328e" />


**2. Target & Port Scope**
Enter the target IP and choose a port scope (e.g., Fast, Default, or All Ports) from the simple prompt—no need to memorize port arguments.


<img width="1920" height="922" alt="Screenshot_2026-06-25_15_40_42" src="https://github.com/user-attachments/assets/f534bdad-c40c-404f-8d3d-bf5798e85069" />



**3. Scan Configuration**
Select advanced Nmap flags from a numbered menu (e.g., `-sV` for Service Versioning, `-O` for OS Detection) by typing a comma-separated list. A loading spinner tracks the background execution.


<img width="1920" height="922" alt="Screenshot_2026-06-25_15_41_06" src="https://github.com/user-attachments/assets/4f74d0a3-ef28-4080-9a1b-bc7bcbfbeb08" />



**4. Clean Results Dashboard**
The tool parses the raw Nmap XML output and presents a clean, color-coded table displaying open ports, services, exact versions, and OS fingerprinting. 


<img width="1920" height="922" alt="Screenshot_2026-06-25_15_41_26" src="https://github.com/user-attachments/assets/d1a7dd7a-9c33-4b91-8ed2-5791a5ef88c1" />


