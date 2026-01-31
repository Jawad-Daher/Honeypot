import os
import sys

HONEYPOT_PORT = 2222
SSH_PORT = 22
LOCAL_IP = "127.0.0.1"

def require_root():
    if os.geteuid() != 0:
        print("[-] Must run as root")
        sys.exit(1)

def enable_dnat():
    print("[+] Enabling SSH → Honeypot DNAT redirection")
    os.system(
        f"iptables -t nat -A PREROUTING "
        f"-p tcp --dport {SSH_PORT} "
        f"-j DNAT --to-destination {LOCAL_IP}:{HONEYPOT_PORT}"
    )

    # Allow forwarded packets (important!)
    os.system(
        "iptables -A FORWARD -p tcp "
        f"--dport {HONEYPOT_PORT} -j ACCEPT"
    )

def disable_dnat():
    print("[+] Removing SSH → Honeypot DNAT redirection")
    os.system(
        f"iptables -t nat -D PREROUTING "
        f"-p tcp --dport {SSH_PORT} "
        f"-j DNAT --to-destination {LOCAL_IP}:{HONEYPOT_PORT}"
    )

    os.system(
        f"iptables -D FORWARD -p tcp "
        f"--dport {HONEYPOT_PORT} -j ACCEPT"
    )

def status():
    print("[+] NAT PREROUTING rules:")
    os.system("iptables -t nat -L PREROUTING -n --line-numbers")

    print("\n[+] FORWARD rules:")
    os.system("iptables -L FORWARD -n --line-numbers")

def usage():
    print("""
Usage:
  sudo python3 honeypot_nat_dnat.py enable
  sudo python3 honeypot_nat_dnat.py disable
  sudo python3 honeypot_nat_dnat.py status
""")

if __name__ == "__main__":
    require_root()

    if len(sys.argv) != 2:
        usage()
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd == "enable":
        enable_dnat()
    elif cmd == "disable":
        disable_dnat()
    elif cmd == "status":
        status()
    else:
        usage()
