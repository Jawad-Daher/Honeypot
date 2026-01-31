import socket
import threading
import json
import time
import random
from datetime import datetime
import paramiko
import os

# =========================
# CONFIG
# =========================
HOST = "0.0.0.0"
PORT = 22
LOG_FILE = "ssh_honeypot.json"
HOST_KEY_FILE = "ssh_host_rsa_key"

# =========================
# BANNER–OS CONSISTENCY
# =========================
SSH_BANNER = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
OS_BANNER = "Ubuntu 20.04.6 LTS (GNU/Linux 5.15.0 x86_64)"

# =========================
# LOAD OR CREATE HOST KEY
# =========================
if not os.path.exists(HOST_KEY_FILE):
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(HOST_KEY_FILE)

HOST_KEY = paramiko.RSAKey(filename=HOST_KEY_FILE)

# =========================
# PER-COMMAND TIMING (seconds)
# =========================
COMMAND_TIMES = {
    "ls": (0.05, 0.25),
    "pwd": (0.02, 0.08),
    "whoami": (0.02, 0.05),
    "uname": (0.01, 0.04),
    "cat": (0.2, 1.2),
    "cd": (0.05, 0.15),
}

# =========================
# FAKE FILE SYSTEM
# =========================
fake_fs = {
    "/": ["bin", "etc", "home", "root"],
    "/root": ["notes.txt", ".bash_history"],
}

fake_files_content = {
    "/root/notes.txt": "TODO: rotate SSH keys\n"
}

# =========================
def log_event(event):
    with open(LOG_FILE, "a") as f:
        json.dump(event, f)
        f.write("\n")

# =========================
class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        self.username = None
        self.password = None
        self.commands = []
        self.cwd = "/root"

        # SESSION-LEVEL VARIANCE
        
        self.machine_speed = random.uniform(0.8, 1.4)

    def check_auth_password(self, username, password):
        self.username = username
        self.password = password

        time.sleep(random.uniform(0.4, 1.8) * self.machine_speed)

        # Probabilistic auth
        if random.random() < 0.4:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_publickey(self, username, key):
        time.sleep(random.uniform(0.3, 1.0))
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        return True

# =========================
def handle_client(client, addr):
    ip = addr[0]
    start_time = datetime.now().isoformat()

    transport = paramiko.Transport(client)
    transport.local_version = SSH_BANNER
    transport.add_server_key(HOST_KEY)

    server = HoneypotServer(ip)

    try:
        transport.start_server(server=server)
    except paramiko.SSHException:
        return

    chan = transport.accept(20)
    if not chan:
        return

    chan.send(f"Welcome to {OS_BANNER}\n")

    while True:
        chan.send(f"root@server:{server.cwd}$ ")
        cmd = chan.recv(1024).decode(errors="ignore").strip()

        if not cmd or cmd == "exit":
            break

        server.commands.append(cmd)
        base_cmd = cmd.split()[0]

        # COMMAND-SPECIFIC TIMING + SESSION VARIANCE

        base_delay = COMMAND_TIMES.get(base_cmd, (0.1, 0.6))
        delay = random.uniform(*base_delay) * server.machine_speed
        time.sleep(delay)

        if cmd == "ls":
            chan.send("  ".join(fake_fs.get(server.cwd, [])) + "\n")
        elif cmd == "pwd":
            chan.send(server.cwd + "\n")
        elif cmd.startswith("cat"):
            file = cmd.split(" ", 1)[1]
            path = f"{server.cwd}/{file}"
            chan.send(fake_files_content.get(path, "Permission denied\n"))
        elif cmd == "whoami":
            chan.send("root\n")
        elif cmd == "uname -a":
            chan.send("Linux server 5.15.0 x86_64 GNU/Linux\n")
        else:
            chan.send("command not found\n")

    log_event({
        "time": start_time,
        "ip": ip,
        "username": server.username,
        "password": server.password,
        "commands": server.commands
    })

    chan.close()
    transport.close()

# =========================
def start_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((HOST, PORT))
    sock.listen(100)

    print(f"[+] Advanced SSH Honeypot listening on port {PORT}")

    while True:
        client, addr = sock.accept()
        threading.Thread(
            target=handle_client,
            args=(client, addr),
            daemon=True
        ).start()

if __name__ == "__main__":
    start_server()
