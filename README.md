<h1 align="center">
  <img src="static/logo.jpg" alt="KittySploit logo" width="88" style="vertical-align: middle;" />
  KittySploit
</h1>

<p align="center"><strong>Find it. Exploit it. Hold the session — one console.</strong></p>

KittySploit is an exploitation and post-exploitation framework: recon and scanning, **800+ exploits**, interactive sessions across **60+ session connectors**, and post modules without juggling separate tools. Optional local-LLM **agent** missions, built-in C2, marketplace UI extensions, and collaboration when you need a team on the same target.

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join-5865F2?logo=discord&logoColor=white)](https://discord.gg/RNskjwSW5W)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support-FFDD00?logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/kittysploitframework)
[![GitHub stars](https://img.shields.io/github/stars/SIA-IOTechnology/Kittysploit-framework?style=social)](https://github.com/SIA-IOTechnology/Kittysploit-framework)

**[Installation](#installation) · [Quick start](#quick-start) · [Full guide](USAGE.md) · [Website](https://kittysploit.com)**

## Why it matters

- **One place for the full chain.** Scanners and auxiliaries surface targets; `use` / `run` drives exploits; `sessions` lands you in shell, browser, database, or cloud connectors for post-exploit — no context switching.
- **Scale without clutter.** Thousands of scanner modules, **800+** exploits, **450+** post modules — surfaced through `search`, workspaces, and the marketplace.
- **Sessions that match the foothold.** Linux/Windows shell, browser JS session, SSH, MySQL/PostgreSQL/Redis/MongoDB, SMB, Kubernetes, AWS/GCP/Azure, PHP webshell, WinRM, Modbus, MQTT, BLE, ONVIF, and dozens more.
- **Agent when you want automation.** Local LLM (Ollama) with mission profiles, scope controls, `--plan-only`, and risk gates for authorized labs.
- **Extensions on the same root.** [KittyProxy](#kittyproxy), [KittyV8](#kittyv8-debugger), KittyCosmic, and the rest install with `market install` — no second framework checkout.

> Use only on targets you own or are **explicitly authorized** to test.

## At a glance

### Startup: your module inventory in one screen

Launch `python3 kittyconsole.py`. The banner summarizes exploits, scanners, listeners, post modules, and more — then you are at the prompt.

<p align="center">
  <img src="docs/screenshots/banner.png" alt="KittySploit banner with module counts and the kittysploit prompt" width="100%">
</p>

### Console workflow: search, listeners, browser server

Everything routes through the same CLI: `doctor`, `search`, `sessions`, `browser_server`, collaboration commands, and the marketplace.

<p align="center">
  <img src="docs/screenshots/cli-interface.png" alt="KittySploit help categories and browser_server start with management URLs" width="100%">
</p>

### [KittyCosmic](https://github.com/SIA-IOTechnology/KittyCosmic) — graphical shell for listeners and payloads

**Repository:** [github.com/SIA-IOTechnology/KittyCosmic](https://github.com/SIA-IOTechnology/KittyCosmic)

The desktop environment ties listeners, backdoor generator, sessions, and extension shortcuts into one workspace (marketplace extension).

<p align="center">
  <img src="docs/screenshots/marketplace.png" alt="KittyCosmic desktop with Listener Manager and Backdoor Generator" width="100%">
</p>

### [KittyCollab](https://github.com/SIA-IOTechnology/KittyCollab) — edit and share modules live

**Repository:** [github.com/SIA-IOTechnology/KittyCollab](https://github.com/SIA-IOTechnology/KittyCollab)

Install with `market install kittycollab`, then `market launch kittycollab` or `python launch_kittycollab.py`.

Collaborative module editing and team workflows — browser auxiliary modules, shared sessions, and chat aligned with the framework tree.

<p align="center">
  <img src="docs/screenshots/kittycollab.png" alt="KittyCollab collaborative editor on a browser_auxiliary module" width="100%">
</p>

## Installation

### Linux and macOS

```bash
git clone https://github.com/SIA-IOTechnology/Kittysploit-framework.git
cd Kittysploit-framework
./install/install.sh
python3 kittyconsole.py
```

One-line install:

```bash
curl -fsSL https://raw.githubusercontent.com/SIA-IOTechnology/Kittysploit-framework/main/install/install-standalone.sh | bash
```

### Windows

```batch
git clone https://github.com/SIA-IOTechnology/Kittysploit-framework.git
cd Kittysploit-framework
install\install.bat
python kittyconsole.py
```

## Quick start

```text
kittysploit> doctor
kittysploit> search cve:2024 type:exploit
kittysploit> use exploits/multi/http/...
kittysploit> run

kittysploit> sessions -l
kittysploit> sessions -i 1
kittysploit> search type:post platform:windows
```

**Automated web mission (authorized lab):**

```bash
kittysploit> agent https://lab.local
```

Shell goal on an internal lab:

```bash
kittysploit> agent http://192.168.56.10 \
  --profile internal-lab \
  --goal obtain-shell \
  --approve-risk intrusive \
  --shell-hunter
```

Use `--plan-only` or `--dry-run` to preview without intrusive actions.

## In the console

- **Exploitation** — `search` / `use` / `run`, payloads, listeners, exploit queues
- **Sessions and C2** — shells, callbacks, pivots, multi-session management
- **Post-exploitation** — modules per session type (gather, manage, pivot, loot)
- **Agent (optional)** — local LLM (Ollama), mission profiles, scope controls
- **Automation** — CLI, API/RPC, and MCP for IDE or scripted workflows
- **Tailnet / KittyNet** — `tailnet` command: mesh inventory, mission scope, HTML board (lab)

Agent profiles, compound evidence, environment variables, and cookbooks are in **[USAGE.md](USAGE.md)**.

## Ecosystem (marketplace UI extensions)

Install from the console — for example `kittysploit> market install kittyproxy`. Each extension adds a `launch_*.py` at the framework root when applicable.

### [KittyProxy](https://github.com/SIA-IOTechnology/KittyProxy)

**Repository:** [github.com/SIA-IOTechnology/KittyProxy](https://github.com/SIA-IOTechnology/KittyProxy)

HTTP/S capture, tech detection, module suggestions, collaboration, and local AI on traffic.

<p align="center">
  <img src="docs/screenshots/kittyproxy-1.png" alt="KittyProxy Analyze view with flows, endpoints, and tech tags" width="100%">
</p>

<p align="center">
  <img src="docs/screenshots/kittyproxy-2.png" alt="KittyProxy collaboration session with AI assistant and attack ideas" width="100%">
</p>

### [KittyV8 Debugger](https://github.com/SIA-IOTechnology/KittyV8Debugger)

**Repository:** [github.com/SIA-IOTechnology/KittyV8Debugger](https://github.com/SIA-IOTechnology/KittyV8Debugger)

Frida memory map, V8 helpers, primitives, and CDP — browser research in one workbench.

<p align="center">
  <img src="docs/screenshots/kittyv8.png" alt="KittyV8 Inspect: memory map, hex dump, and Analyze V8" width="100%">
</p>

### [KittyOsint](https://github.com/SIA-IOTechnology/KittyOsint)

**Repository:** [github.com/SIA-IOTechnology/KittyOsint](https://github.com/SIA-IOTechnology/KittyOsint)

Graph-first OSINT: transforms, entity inspector, and pivoting on domains and assets.

<p align="center">
  <img src="docs/screenshots/kittyosint.png" alt="KittyOsint graph around a domain with transforms and entity inspector" width="100%">
</p>

### [KittyProtocol](https://github.com/SIA-IOTechnology/KittyProtocol)

**Repository:** [github.com/SIA-IOTechnology/KittyProtocol](https://github.com/SIA-IOTechnology/KittyProtocol)

Flow analysis, risk scoring, TLS/HTTP dissection, and investigation tooling on PCAP or live capture.

<p align="center">
  <img src="docs/screenshots/kittyprotocol.png" alt="KittyProtocol flows list and TLS analyzer with risk score" width="100%">
</p>

| Project | Repository | Purpose |
| --- | --- | --- |
| KittyCosmic | [KittyCosmic](https://github.com/SIA-IOTechnology/KittyCosmic) | Graphical desktop shell |
| KittyProxy | [KittyProxy](https://github.com/SIA-IOTechnology/KittyProxy) | HTTP capture and analysis |
| KittyV8 Debugger | [KittyV8Debugger](https://github.com/SIA-IOTechnology/KittyV8Debugger) | V8 / browser memory workbench |
| KittyOsint | [KittyOsint](https://github.com/SIA-IOTechnology/KittyOsint) | Visual OSINT graph |
| KittyProtocol | [KittyProtocol](https://github.com/SIA-IOTechnology/KittyProtocol) | Protocol analysis |
| KittyCluster | [KittyCluster](https://github.com/SIA-IOTechnology/KittyCluster) | Remote fleet / cluster control |
| KittyCollab | [KittyCollab](https://github.com/SIA-IOTechnology/KittyCollab) | Collaborative module editor |

[Site and marketplace](https://kittysploit.com) · [Wiki](https://github.com/SIA-IOTechnology/Kittysploit-framework/wiki) · [Buy Me a Coffee](https://buymeacoffee.com/kittysploitframework)

## Community

- [Discord](https://discord.gg/RNskjwSW5W)
- [Issues](https://github.com/SIA-IOTechnology/Kittysploit-framework/issues)
- [Buy Me a Coffee](https://buymeacoffee.com/kittysploitframework)
- [Liberapay](https://liberapay.com/KittySploit/donate)

The project is still evolving — validate in a lab before production engagements.

## Acknowledgments

Thanks to [Woody](https://github.com/v-Woody) for their contributions.

## License

Released under the [MIT License](LICENSE).