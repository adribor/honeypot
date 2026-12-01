import socket
import threading
import json
import time
import shlex
import re
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime, timezone, timedelta

HOST = "0.0.0.0"
PORT = 2323
LOG_FILE = "/app/logs/honeypot.jsonl"

# Limiti di sicurezza e anti-spam
MAX_CONNECTIONS = threading.BoundedSemaphore(20)
RATE_LIMIT_WINDOW = 60  # secondi
RATE_LIMIT_MAX = 5      # max connessioni per IP nella finestra
ip_tracker = {}
ip_lock = threading.Lock()

# Configurazione Log con rotazione automatica (max ~60MB totali)
logger = logging.getLogger("HoneypotLogger")
logger.setLevel(logging.INFO)
handler = RotatingFileHandler(
    LOG_FILE,
    maxBytes=10 * 1024 * 1024,
    backupCount=5,
    encoding="utf-8"
)
logger.addHandler(handler)

def log_event(data: dict):
    data["timestamp"] = datetime.now(timezone.utc).isoformat()
    logger.info(json.dumps(data))
    print(f"[{data['timestamp']}] {data['src_ip']}:{data['src_port']} -> {data.get('event')} {data.get('command', '')}")

def is_rate_limited(ip: str) -> bool:
    now = time.time()
    with ip_lock:
        timestamps = [t for t in ip_tracker.get(ip, []) if now - t < RATE_LIMIT_WINDOW]
        if len(timestamps) >= RATE_LIMIT_MAX:
            ip_tracker[ip] = timestamps
            return True
        timestamps.append(now)
        ip_tracker[ip] = timestamps
        return False

def clean_telnet_input(raw_bytes: bytes) -> str:
    cleaned = bytearray()
    i = 0
    while i < len(raw_bytes):
        if raw_bytes[i] == 0xFF and i + 2 < len(raw_bytes):
            i += 3
        else:
            cleaned.append(raw_bytes[i])
            i += 1
    return cleaned.decode("utf-8", errors="replace").strip()

def create_fake_fs(username: str) -> dict:
    home = "/root" if username == "root" else f"/home/{username}"
    dirs = {"/", "/root", "/home", f"{home}/snap", "/etc", "/tmp", "/var", "/var/log", "/var/run"}
    if username != "root":
        dirs.add(home)

    return {
        "cwd": home,
        "home": home,
        "dirs": dirs,
        "files": {
            f"{home}/notes.txt": "DB_PASS=Sup3rS3cr3tDB!\nTODO: update firewall rules\n",
            f"{home}/backup.tar.gz": "[binary data]",
            f"{home}/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\nexport PS1='\\u@\\h:\\w\\$ '\n",
            "/etc/passwd": (
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin\n"
                f"{username}:x:1000:1000::/home/{username}:/bin/bash\n"
            ),
            "/etc/hostname": "ubuntu\n",
            "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n',
            "/proc/cpuinfo": (
                "processor\t: 0\n"
                "model name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n"
                "cpu MHz\t\t: 2399.998\n"
            ),
        }
    }

def resolve_path(fs: dict, target: str) -> str:
    if not target or target == "~":
        return fs["home"]
    if target.startswith("~/"):
        target = fs["home"] + target[1:]
    if not target.startswith("/"):
        target = fs["cwd"].rstrip("/") + "/" + target
    parts = []
    for p in target.split("/"):
        if p in ("", "."):
            continue
        elif p == "..":
            if parts:
                parts.pop()
        else:
            parts.append(p)
    return "/" + "/".join(parts)

def format_prompt(username: str, fs: dict) -> bytes:
    symbol = "#" if username == "root" else "$"
    cwd = fs["cwd"]
    if cwd == fs["home"]:
        display_cwd = "~"
    elif cwd.startswith(fs["home"] + "/"):
        display_cwd = "~" + cwd[len(fs["home"]):]
    else:
        display_cwd = cwd
    return f"{username}@ubuntu:{display_cwd}{symbol} ".encode("utf-8")

def execute_single_command(cmd_line: str, username: str, fs: dict) -> str:
    cmd_line = cmd_line.strip()
    if not cmd_line:
        return ""

    try:
        tokens = shlex.split(cmd_line)
    except ValueError:
        tokens = cmd_line.split()

    if not tokens:
        return ""

    cmd = tokens[0]
    args = tokens[1:]
    flags = [a for a in args if a.startswith("-")]
    params = [a for a in args if not a.startswith("-")]

    # Comandi shell IoT / router tipici dei botnet
    if cmd in ("sh", "bash", "shell", "enable", "system", "linuxshell"):
        return ""

    # Simulazione esecuzione di un file binario/malware scaricato (es. ./mirai.arm)
    if cmd.startswith("./") or cmd.startswith("/tmp/") or cmd.startswith("/var/run/"):
        target = resolve_path(fs, cmd)
        if target in fs["files"]:
            return f"bash: {cmd}: cannot execute binary file: Exec format error\r\n"
        return f"bash: {cmd}: No such file or directory\r\n"

    if cmd == "pwd":
        return fs["cwd"] + "\r\n"

    elif cmd == "whoami":
        return username + "\r\n"

    elif cmd == "id":
        if username == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\r\n"
        return f"uid=1000({username}) gid=1000({username}) groups=1000({username}),27(sudo)\r\n"

    elif cmd == "uname":
        if "-a" in flags:
            return "Linux ubuntu 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n"
        return "Linux\r\n"

    elif cmd == "df":
        return (
            "Filesystem     1K-blocks    Used Available Use% Mounted on\r\n"
            "/dev/sda1       20511356 4312040  15134360  23% /\r\n"
            "tmpfs            1014240       0   1014240   0% /dev/shm\r\n"
        )

    elif cmd == "free":
        return (
            "               total        used        free      shared  buff/cache   available\r\n"
            "Mem:         2028480      412320     1104120       12400      512040     1452100\r\n"
            "Swap:        1048572           0     1048572\r\n"
        )

    elif cmd == "cd":
        raw_target = params[0] if params else "~"
        target = resolve_path(fs, raw_target)
        if target in fs["dirs"]:
            if target.startswith("/root") and username != "root":
                return f"bash: cd: {raw_target}: Permission denied\r\n"
            fs["cwd"] = target
            return ""
        elif target in fs["files"]:
            return f"bash: cd: {raw_target}: Not a directory\r\n"
        return f"bash: cd: {raw_target}: No such file or directory\r\n"

    elif cmd == "ls":
        raw_target = params[0] if params else fs["cwd"]
        target = resolve_path(fs, raw_target)
        if target.startswith("/root") and username != "root":
            return f"ls: cannot open directory '{raw_target}': Permission denied\r\n"
        if target in fs["files"]:
            name = target.split("/")[-1]
            if any("l" in f for f in flags):
                return f"-rw-r--r-- 1 {username} {username} {len(fs['files'][target])} Nov 12 08:14 {name}\r\n"
            return name + "\r\n"
        if target not in fs["dirs"]:
            return f"ls: cannot access '{raw_target}': No such file or directory\r\n"

        show_all = any("a" in f for f in flags)
        long_fmt = any("l" in f for f in flags)
        entries = []

        for d in sorted(fs["dirs"]):
            parent = "/" + "/".join(d.strip("/").split("/")[:-1]) if d != "/" else ""
            if parent == target and d != "/":
                name = d.split("/")[-1]
                if not show_all and name.startswith("."):
                    continue
                entries.append((name, True, 4096))

        for f_path, content in sorted(fs["files"].items()):
            parent = "/" + "/".join(f_path.strip("/").split("/")[:-1])
            if parent == target:
                name = f_path.split("/")[-1]
                if not show_all and name.startswith("."):
                    continue
                entries.append((name, False, len(content)))

        if not entries:
            return ""
        if long_fmt:
            lines = [f"total {len(entries) * 4}"]
            for name, is_dir, size in entries:
                perms = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                lines.append(f"{perms} 2 {username} {username} {size:5d} Nov 12 08:14 {name}")
            return "\r\n".join(lines) + "\r\n"
        return "  ".join(e[0] for e in entries) + "\r\n"

    elif cmd == "cat":
        if not params:
            return ""
        out = []
        for p in params:
            target = resolve_path(fs, p)
            if target in fs["dirs"]:
                out.append(f"cat: {p}: Is a directory")
            elif target in fs["files"]:
                if target.startswith("/root") and username != "root":
                    out.append(f"cat: {p}: Permission denied")
                else:
                    out.append(fs["files"][target].rstrip("\n"))
            else:
                out.append(f"cat: {p}: No such file or directory")
        return "\r\n".join(out) + "\r\n"

    elif cmd == "man":
        if not params:
            return "What manual page do you want?\r\nFor example, try 'man man'.\r\n"
        return f"No manual entry for {params[0]}\r\n"

    elif cmd in ("wget", "curl"):
        url = params[-1] if params else "index.html"
        fname = url.split("/")[-1] or "index.html"
        fs["files"][resolve_path(fs, fname)] = "#!/bin/sh\n# simulated payload\n"
        return f"Saving to: '{fname}'\r\n100%[===================>] 4.12K  --.-KB/s    in 0.001s\r\n"

    elif cmd in ("chmod", "chown", "touch", "mkdir"):
        if cmd == "mkdir" and params:
            fs["dirs"].add(resolve_path(fs, params[0]))
        elif cmd == "touch" and params:
            fs["files"].setdefault(resolve_path(fs, params[0]), "")
        return ""

    elif cmd == "rm":
        if not params:
            return "rm: missing operand\r\n"
        target = resolve_path(fs, params[0])
        if target in fs["files"]:
            del fs["files"][target]
            return ""
        return f"rm: cannot remove '{params[0]}': No such file or directory\r\n"

    elif cmd == "echo":
        return " ".join(params) + "\r\n"

    elif cmd == "sudo":
        if username == "root":
            return execute_single_command(" ".join(args), username, fs)
        return f"[sudo] password for {username}: \r\nSorry, try again.\r\n"

    elif cmd == "ps":
        return (
            "  PID TTY          TIME CMD\r\n"
            " 1042 pts/0    00:00:00 bash\r\n"
            " 1089 pts/0    00:00:00 ps\r\n"
        )

    elif cmd == "busybox":
        return "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\r\n"

    return f"bash: {cmd}: command not found\r\n"

def simulate_command(cmd_line: str, username: str, fs: dict) -> str:
    # Supporta comandi concatenati con ;, && o || (tipico dei botnet)
    sub_commands = re.split(r'\s*(?:;|&&|\|\|)\s*', cmd_line)
    outputs = []
    for sub in sub_commands:
        if sub.strip():
            res = execute_single_command(sub, username, fs)
            if res:
                outputs.append(res)
    return "".join(outputs)

def handle_client(conn: socket.socket, addr: tuple):
    src_ip, src_port = addr
    conn.settimeout(20.0)
    log_event({"src_ip": src_ip, "src_port": src_port, "event": "connection_opened"})

    try:
        conn.sendall(b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27")
        try:
            conn.settimeout(1.0)
            _ = conn.recv(1024)
        except socket.timeout:
            pass
        finally:
            conn.settimeout(20.0)

        conn.sendall(b"\r\nUbuntu 22.04.3 LTS\r\n")
        authenticated = False
        username = ""
        for attempt in range(1, 4):
            conn.sendall(b"login: ")
            raw_user = conn.recv(1024)
            if not raw_user:
                return
            username = clean_telnet_input(raw_user)

            conn.sendall(b"Password: ")
            raw_pass = conn.recv(1024)
            if not raw_pass:
                return
            password = clean_telnet_input(raw_pass)

            log_event({
                "src_ip": src_ip,
                "src_port": src_port,
                "event": "login_attempt",
                "attempt": attempt,
                "username": username,
                "password": password
            })

            if attempt >= 2 and username:
                authenticated = True
                break
            else:
                time.sleep(1.5)
                conn.sendall(b"\r\nLogin incorrect\r\n")

        if not authenticated:
            return

        fs = create_fake_fs(username)
        yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%a %b %d %H:%M:%S %Y")
        welcome = (
            f"\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
            f"Last login: {yesterday} from 192.168.1.45\r\n"
        )
        conn.sendall(welcome.encode("utf-8"))

        command_count = 0
        while command_count < 50:
            conn.sendall(format_prompt(username, fs))
            raw_cmd = conn.recv(2048)
            if not raw_cmd:
                break

            cmd = clean_telnet_input(raw_cmd)
            log_event({
                "src_ip": src_ip,
                "src_port": src_port,
                "event": "command_executed",
                "username": username,
                "cwd": fs["cwd"],
                "command": cmd
            })

            if cmd in ("exit", "logout", "quit"):
                conn.sendall(b"logout\r\n")
                break

            output = simulate_command(cmd, username, fs)
            if output:
                conn.sendall(output.encode("utf-8"))

            command_count += 1

    except socket.timeout:
        log_event({"src_ip": src_ip, "src_port": src_port, "event": "timeout"})
    except Exception as e:
        log_event({"src_ip": src_ip, "src_port": src_port, "event": "error", "details": str(e)})
    finally:
        conn.close()
        log_event({"src_ip": src_ip, "src_port": src_port, "event": "connection_closed"})

def client_wrapper(conn: socket.socket, addr: tuple):
    try:
        handle_client(conn, addr)
    finally:
        MAX_CONNECTIONS.release()

def start_honeypot():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(50)
        print(f"[*] Honeypot Telnet Medium-Interaction attivo su {HOST}:{PORT}...")

        while True:
            conn, addr = server.accept()
            if is_rate_limited(addr[0]):
                conn.close()
                continue
            if MAX_CONNECTIONS.acquire(blocking=False):
                thread = threading.Thread(target=client_wrapper, args=(conn, addr), daemon=True)
                thread.start()
            else:
                conn.close()

if __name__ == "__main__":
    start_honeypot()
