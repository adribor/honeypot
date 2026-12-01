# Telnet Medium-Interaction Honeypot

A containerized, medium-interaction Telnet honeypot implemented in Python. It is designed to observe brute-force login attempts and collect common Linux and IoT botnet commands—such as Mirai-style payloads—in a controlled environment.

The honeypot presents a simulated shell and virtual filesystem while isolating activity through Docker security controls.

## Features

- **Medium-interaction environment**: Simulates directory navigation, system files, and frequently used Linux or IoT commands.
- **Virtual filesystem**: Provides read-only simulated files, including paths such as `/etc/passwd` and `/proc/cpuinfo`.
- **Chained command support**: Handles commands separated by `;`, `&&`, and `||`.
- **Credential capture**: Records attempted usernames and passwords in JSON Lines format.
- **Command logging**: Preserves executed commands and connection metadata for later analysis.
- **Container hardening**:
  - Runs with restricted container privileges
  - Uses a read-only root filesystem
  - Drops all Linux capabilities
  - Applies memory, swap, and CPU limits
  - Uses Docker JSON-file log rotation
- **Abuse controls**: Includes per-IP rate limiting and automatic connection limits.

## Architecture

The service exposes Telnet on TCP port `2323` and executes commands inside an isolated container. No real host filesystem or shell is used for command execution.

```text
Client
  │
  │ Telnet / TCP 2323
  ▼
Docker container
  ├── honeypot.py   # Telnet server and virtual shell
  ├── analyze.py    # Log analysis utility
  └── logs/         # JSON Lines event logs
```

## Requirements

- Docker
- Docker Compose
- Python 3 (for optional host-side log analysis)

## Quick Start

Clone the repository and start the honeypot:

```bash
git clone https://github.com/adribor/honeypot.git
cd honeypot
docker compose up -d --build
```

The Telnet service is available on port `2323`:

```bash
telnet localhost 2323
```

Stop the service with:

```bash
docker compose down
```

## Container Configuration

The Docker Compose configuration provides the following defaults:

| Setting | Value |
| --- | --- |
| Host port | `2323` |
| Container port | `2323` |
| Memory limit | `128 MB` |
| Swap limit | `256 MB` |
| CPU limit | `0.5` CPU |
| Privilege escalation | Disabled |
| Root filesystem | Read-only |
| Dropped capabilities | All |

Container logs and application events are stored in the `./logs` directory.

## Viewing Application Logs

Follow the container output:

```bash
docker compose logs -f
```

Inspect the generated JSON Lines log:

```bash
cat logs/honeypot.jsonl
```

## Log Analysis

Run the included analysis utility to summarize captured activity:

```bash
python3 analyze.py
```

The utility reports:

- Total connection events
- Most active source IP addresses
- Most frequently attempted credentials
- Most frequently executed commands

## Security Considerations

- Deploy the honeypot only in an isolated network or dedicated environment.
- Do not expose it to the public internet unless the deployment infrastructure is specifically designed for hostile traffic.
- Review firewall, monitoring, and retention requirements before deployment.
- The virtual filesystem does not provide access to the host system, but no honeypot should be considered a substitute for host-level monitoring and intrusion controls.
- Exercise caution when processing captured credentials or commands, and avoid redistributing sensitive or malicious artifacts without appropriate safeguards.

## Disclaimer

This project is intended solely for educational, defensive security, and authorized security research purposes. The author does not encourage or authorize unauthorized scanning, intrusion, or misuse of systems.

Use this software only on networks and infrastructure for which you have explicit permission.
