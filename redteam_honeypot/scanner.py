import socket
from scapy.all import IP, TCP, sr1

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP"
}

def full_tcp_scan(ip, start_port=1, end_port=1024):
    open_ports = []
    print(f"[*] Full TCP scan {start_port}-{end_port} on {ip}")
    for port in range(start_port, end_port + 1):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            if result == 0:

                service = SERVICE_MAP.get(port, "Unknown")
                print(f"[+] Port {port} open ({service}) [Full TCP]")
                open_ports.append((port, service))
            sock.close()
        except Exception:
            pass
    return open_ports

def syn_scan(ip, start_port=1, end_port=1024):
    open_ports = []
    print(f"[*] SYN scan {start_port}-{end_port} on {ip}")
    for port in range(start_port, end_port + 1):
        pkt = IP(dst=ip)/TCP(dport=port, flags="S")
        resp = sr1(pkt, timeout=1, verbose=0)
        if resp and resp.haslayer(TCP):
            if resp[TCP].flags == 0x12:  # SYN-ACK
                service = SERVICE_MAP.get(port, "Unknown")
                print(f"[+] Port {port} open ({service}) [SYN scan]")
                open_ports.append((port, service))
                # Send RST to close
                rst_pkt = IP(dst=ip)/TCP(dport=port, flags="R")
                sr1(rst_pkt, timeout=1, verbose=0)
    return open_ports

def save_results(results, filename="scan_results.txt"):
    with open("scan_results.txt", "w") as f:
        for port, service in results:
            f.write(f"Port {port}: {service}\n")
    print(f"[✓] Results saved to {filename}")

def main():
    while True:
        print("----------------------------------")
        target_ip = input("|   Give me IP target (or -1 to exit): ")
        if target_ip == "-1":
            print("[-] Exiting program.")
            break

        print("----------------------------------")
        print("|   Choose your mode:             |")
        print("|   1 - Full TCP connection       |")
        print("|   2 - Half-open SYN connection  |")
        print("|   3 - Save last results to file |")
        print("|   -1 - Exit                     |")
        print("----------------------------------")
        choice = input("|   *****: ")

        if choice == "1":
            results = full_tcp_scan(target_ip)
            print("\n[✓] Scan complete.")
            for port, service in results:
                print(f"Port {port}: {service}")

        elif choice == "2":
            results = syn_scan(target_ip)
            print("\n[✓] Scan complete.")
            for port, service in results:
                print(f"Port {port}: {service}")

        elif choice == "3":
            try:
                save_results(results)
            except NameError:
                print("[-] No results to save yet. Run a scan first.")

        elif choice == "-1":
            print("[-] Exiting program.")
            break

        else:
            print("[-] Invalid choice, try again.")

if __name__ == "__main__":
    main()
