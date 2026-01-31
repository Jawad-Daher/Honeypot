import socket
import threading
import json
import time
import random
import os
from datetime import datetime
import paramiko
import tkinter as tk
from tkinter import scrolledtext

# =========================
# CONFIG
# =========================
HOST = "192.168.1.70"
PORT = 22
LOG_FILE = "ssh_honeypot.json"
HOST_KEY_FILE = "ssh_host_rsa_key"

SSH_BANNER = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
OS_BANNER = "Ubuntu 20.04.6 LTS (GNU/Linux 5.15.0 x86_64)"

running = False
session_count = 0

# =========================
# HOST KEY
# =========================
if not os.path.exists(HOST_KEY_FILE):
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(HOST_KEY_FILE)

HOST_KEY = paramiko.RSAKey(filename=HOST_KEY_FILE)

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

def gui_log(msg):
    output.insert(tk.END, msg + "\n")
    output.see(tk.END)

# =========================
class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, ip):
        self.ip = ip
        self.username = None
        self.password = None
        self.commands = []
        self.cwd = "/root"
        self.machine_speed = random.uniform(0.8, 1.4)

    def check_auth_password(self, username, password):
        self.username = username
        self.password = password
        time.sleep(random.uniform(0.4, 1.5))
        return paramiko.AUTH_SUCCESSFUL if random.random() < 0.4 else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        return True

    def check_channel_exec_request(self, channel, command):
        return True

# =========================
def handle_client(client, addr):
    global session_count
    ip = addr[0]
    start_time = datetime.now().isoformat()
    session_count += 1
    gui_log(f"[+] New connection from {ip}")

    transport = paramiko.Transport(client)
    transport.local_version = SSH_BANNER
    transport.add_server_key(HOST_KEY)
    server = HoneypotServer(ip)

    try:
        transport.start_server(server=server)
        chan = transport.accept(20)
        if not chan:
            return

        chan.send(f"Welcome to {OS_BANNER}\n\n")

        while True:
            chan.send(f"root@server:{server.cwd}$ ")
            data = chan.recv(1024)
            if not data:
                break

            cmd = data.decode(errors="ignore").strip()
            if not cmd or cmd == "exit":
                break

            server.commands.append(cmd)
            gui_log(f"[{ip}] $ {cmd}")

            if cmd == "ls":
                chan.send("  ".join(fake_fs.get(server.cwd, [])) + "\n")
            elif cmd == "pwd":
                chan.send(server.cwd + "\n")
            elif cmd.startswith("cd"):
                target = cmd.split(" ", 1)[1] if " " in cmd else "/"
                if target in fake_fs:
                    server.cwd = target
                else:
                    chan.send("No such file or directory\n")
            elif cmd.startswith("cat"):
                parts = cmd.split(" ", 1)
                if len(parts) < 2:
                    chan.send("cat: missing file operand\n")
                else:
                    path = f"{server.cwd}/{parts[1]}"
                    chan.send(fake_files_content.get(path, "Permission denied\n"))
            elif cmd == "whoami":
                chan.send("root\n")
            elif cmd.startswith("uname"):
                chan.send("Linux server 5.15.0 x86_64 GNU/Linux\n")
            else:
                chan.send("command not found\n")

    finally:
        log_event({
            "time": start_time,
            "ip": ip,
            "username": server.username,
            "password": server.password,
            "commands": server.commands
        })
        gui_log(f"[-] Session closed {ip}")
        transport.close()

# =========================
def honeypot_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((HOST, PORT))
    sock.listen(100)
    gui_log(f"[*] Honeypot started on port {PORT}")

    while running:
        try:
            client, addr = sock.accept()
            threading.Thread(target=handle_client, args=(client, addr), daemon=True).start()
        except:
            break

    sock.close()

# =========================
def start_honeypot():
    global running
    if not running:
        running = True
        threading.Thread(target=honeypot_server, daemon=True).start()

def stop_honeypot():
    global running
    running = False
    gui_log("[!] Honeypot stopped")

# =========================
# GUI
# =========================
root = tk.Tk()
root.title("SSH Honeypot Dashboard")
root.geometry("750x450")

frame = tk.Frame(root)
frame.pack(pady=5)

start_btn = tk.Button(frame, text="Start Honeypot", bg="green", fg="white", command=start_honeypot)
start_btn.pack(side=tk.LEFT, padx=10)

stop_btn = tk.Button(frame, text="Stop Honeypot", bg="red", fg="white", command=stop_honeypot)
stop_btn.pack(side=tk.LEFT)

output = scrolledtext.ScrolledText(root, width=90, height=22)
output.pack(pady=10)

root.mainloop()