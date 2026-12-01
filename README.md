# Telnet Medium-Interaction Honeypot

A high-simulation Telnet honeypot written in Python and containerized with Docker, designed to safely capture brute-force attempts and IoT botnet commands (e.g., Mirai-style payloads).

## Features
- **In-Memory Virtual Filesystem:** Simulates directories, system files (`/etc/passwd`, `/proc/cpuinfo`), and common Linux/IoT commands (`ls`, `cd`, `cat`, `wget`, `curl`, `df`, `free`, `sudo`, etc.).
- **Chained Command Support:** Parses and executes chained commands using `;`, `&&`, and `||`.
- **Hardened & Secure:** Runs as a non-root user with a read-only root filesystem (`read_only`), all Linux capabilities dropped (`cap_drop: ALL`), strict RAM/CPU limits, per-IP rate limiting, and automatic log rotation.

## Quick Start with Docker Compose
```bash
docker compose up -d --build
```

## Log Analysis
```bash
python3 analyze.py
```

## Disclaimer
This project is intended for educational and security research purposes only.
