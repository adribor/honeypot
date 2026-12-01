import json
from collections import Counter

LOG_FILE = "logs/honeypot.jsonl"

ips = Counter()
creds = Counter()
commands = Counter()

try:
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            try:
                entry = json.loads(line)
                event = entry.get("event")
                if event == "connection_opened":
                    ips[entry.get("src_ip")] += 1
                elif event == "login_attempt":
                    creds[f"{entry.get('username')}:{entry.get('password')}"] += 1
                elif event == "command_executed":
                    commands[entry.get("command")] += 1
            except json.JSONDecodeError:
                continue

    print(f"\n--- TOTALE CONNESSIONI: {sum(ips.values())} ---")
    print("\n[Top 10 IP Attaccanti]")
    for ip, count in ips.most_common(10):
        print(f"  {ip}: {count}")

    print("\n[Top 10 Credenziali Provate]")
    for cred, count in creds.most_common(10):
        print(f"  {cred}: {count}")

    print("\n[Top 15 Comandi Eseguiti]")
    for cmd, count in commands.most_common(15):
        print(f"  {cmd}: {count}")

except FileNotFoundError:
    print("Nessun file di log trovato in logs/honeypot.jsonl")
