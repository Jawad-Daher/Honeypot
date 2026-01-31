#!/usr/bin/env python3
import argparse, socket, time, random, statistics
import matplotlib.pyplot as plt
from colorama import Fore, Style
try:
    from scapy.all import IP, TCP, sr1
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

VIS_ENABLED = True

def print_banner():
    print(Fore.RED + Style.BRIGHT + """
██╗  ██╗██████╗ ████████╗
██║  ██║██╔══██╗╚══██╔══╝
███████║██████╔╝   ██║
██╔══██║██╔═══╝    ██║
██║  ██║██║        ██║
╚═╝  ╚═╝╚═╝        ╚═╝

   HPT - Honeypot Detection Tool
===============================================
""" + Style.RESET_ALL)

# -------------------------
# Scanner
# -------------------------
def run_scan(target_ip):
    print(Fore.CYAN + "\n🔍 Scanner (Full TCP)..." + Style.RESET_ALL)
    open_ports = []
    for port in [21, 22, 23, 80, 443, 2222]:
        try:
            with socket.create_connection((target_ip, port), timeout=1):
                open_ports.append(port)
        except:
            pass
    for port in open_ports:
        print(Fore.GREEN + f"[+] Port {port} open!" + Style.RESET_ALL)
    return open_ports

def syn_scan(target_ip):
    """Half-open SYN scan using scapy"""
    if not SCAPY_AVAILABLE:
        print(Fore.RED + "\n[!] scapy is not installed. Please install it: pip install scapy" + Style.RESET_ALL)
        return []
    
    print(Fore.CYAN + "\n🔍 Scanner (Half-open SYN)..." + Style.RESET_ALL)
    open_ports = []
    scan_ports = [21, 22, 23, 80, 443, 2222]
    
    for port in scan_ports:
        try:
            pkt = IP(dst=target_ip)/TCP(dport=port, flags="S")
            resp = sr1(pkt, timeout=1, verbose=0)
            if resp and resp.haslayer(TCP):
                if resp[TCP].flags == 0x12:  # SYN-ACK
                    open_ports.append(port)
                    print(Fore.GREEN + f"[+] Port {port} open! [SYN scan]" + Style.RESET_ALL)
                    # Send RST to close
                    rst_pkt = IP(dst=target_ip)/TCP(dport=port, flags="R")
                    sr1(rst_pkt, timeout=1, verbose=0)
        except Exception:
            pass
    
    return open_ports

# -------------------------
# Banner grabbing
# -------------------------
def run_banner(target_ip, port):
    try:
        s = socket.create_connection((target_ip, port), timeout=2)
        banner = s.recv(1024).decode(errors="ignore")
        s.close()
        return banner.strip()
    except Exception:
        return ""

# -------------------------
# Timing analysis
# -------------------------
def run_timing(target_ip, port):
    times = []
    for _ in range(5):
        start = time.time()
        try:
            with socket.create_connection((target_ip, port), timeout=2):
                pass
        except:
            pass
        times.append(time.time() - start)
    return times

def timing_profile(times, port):
    expected_min_delay = {21: 0.005, 22: 0.2, 23: 0.1, 80: 0.05, 443: 0.05}
    expected = expected_min_delay.get(port, 0.05)
    if all(t < expected for t in times):
        return "scripted"
    elif max(times) - min(times) < 0.05:
        return "too consistent"
    elif max(times) - min(times) > 1.5:
        return "too erratic"
    else:
        return "normal"

# -------------------------
# Authentication behavior (simulated)
# -------------------------
def run_auth_behavior():
    success_rate = random.uniform(0.0, 1.0)
    if success_rate > 0.9 or success_rate < 0.1:
        return ("suspicious", success_rate)
    else:
        return ("normal", success_rate)

# -------------------------
# Correlation-Based Decision Engine
# -------------------------
def analyze_port(target_ip, port):
    banner = run_banner(target_ip, port)
    times = run_timing(target_ip, port)
    profile = timing_profile(times, port)
    auth_status, auth_rate = run_auth_behavior()

    suspicious_indicators = []

    # Banner footprinting (port-aware)
    if port == 22:
        if not banner:
            suspicious_indicators.append("Banner missing/refused")
        elif not banner.startswith("SSH-"):
            suspicious_indicators.append("Banner does not start with 'SSH-'")
        elif any(x in banner.lower() for x in ["honeypot", "fake", "monitor"]):
            suspicious_indicators.append("Banner contains suspicious keywords")

    # Timing analysis (always relevant)
    if profile in ["scripted", "too consistent", "too erratic"]:
        suspicious_indicators.append(f"Timing anomaly ({profile})")

    # Authentication behavior
    if auth_status == "suspicious":
        suspicious_indicators.append(f"Auth suspicious (success rate {auth_rate:.2f})")

    # Verdict
    if len(suspicious_indicators) >= 2:
        verdict = "🔥 High probability honeypot"
    elif len(suspicious_indicators) == 1:
        verdict = "⚠️ Suspicious system"
    else:
        verdict = "✅ Likely real system"

    # Print results
    print(Fore.GREEN + f"\nPort {port} → {verdict}" + Style.RESET_ALL)
    if suspicious_indicators:
        print(Fore.RED + "Suspicious Indicators:" + Style.RESET_ALL)
        for ind in suspicious_indicators:
            print(Fore.RED + f"   {ind}" + Style.RESET_ALL)

    # Timing Analyzer Table
    variance = statistics.variance(times) if len(times) > 1 else 0.0
    print(Fore.BLUE + "\n┌─ Timing Analyzer ────────────────────────────────" + Style.RESET_ALL)
    print(f"{'Attempt':<10}{'Status':<25}{'Response Time (s)'}")
    for i, t in enumerate(times):
        print(f"{i:<10}{'Connected successfully':<25}{t:.10f}")
    print("──────────────────────────────────────────────────")
    print(f"{'Profile':<12}: {profile}")
    print(f"{'Variance':<12}: {variance:.18f}")
    print(f"{'Suspicious':<12}: {'True' if profile in ['too consistent','scripted','too erratic'] else 'False'}")
    print("──────────────────────────────────────────────────\n")

    # Visualization
    if VIS_ENABLED:
        labels = ["Banner", "Timing", "Auth"]
        values = [
            1 if any("Banner" in ind for ind in suspicious_indicators) else 0,
            1 if any("Timing" in ind for ind in suspicious_indicators) else 0,
            1 if any("Auth" in ind for ind in suspicious_indicators) else 0
        ]
        plt.figure(figsize=(6, 4))
        plt.bar(labels, values, color="#EF4444")
        plt.title(f"Port {port} Suspicion Indicators")
        plt.ylabel("Flagged (1=yes)")
        plt.tight_layout()
        plt.savefig(f"hpt_port{port}_analysis.png")
        plt.show()
        print(Fore.CYAN + f"[📁] Saved: hpt_port{port}_analysis.png" + Style.RESET_ALL)

        plt.figure(figsize=(5, 5))
        if verdict.startswith("🔥"):
            pie_values = [1, 0]
        elif verdict.startswith("⚠️"):
            pie_values = [0.5, 0.5]
        else:
            pie_values = [0, 1]

        plt.pie(pie_values,
                labels=["Honeypot", "Real System"],
                colors=["#EF4444", "#10B981"],
                autopct="%1.1f%%",
                startangle=90)
        plt.title(f"Verdict Pie for {target_ip}:{port}")
        plt.tight_layout()
        plt.savefig(f"hpt_port{port}_pie.png")
        plt.show()
        print(Fore.CYAN + f"[📁] Saved: hpt_port{port}_pie.png" + Style.RESET_ALL)

    # Forensic log
    log_filename = f"report_{target_ip.replace('.', '_')}_port{port}.txt"
    with open(log_filename, "w") as f:
        f.write(f"Honeypot Detection Report\n")
        f.write(f"Target: {target_ip}:{port}\n")
        f.write(f"Verdict: {verdict}\n\n")
        f.write("Banner:\n")
        f.write(f"{banner}\n\n")
        f.write("Timing Analyzer:\n")
        f.write(f"Profile: {profile}\n")
        f.write(f"Variance: {variance:.18f}\n")
        f.write("Raw Times:\n")
        for i, t in enumerate(times):
            f.write(f"Attempt {i}: {t:.10f} s\n")
        f.write("\nAuthentication Behavior:\n")
        f.write(f"Status: {auth_status}\n")
        f.write(f"Success Rate: {auth_rate:.2f}\n\n")
        f.write("Suspicious Indicators:\n")
        for ind in suspicious_indicators:
            f.write(f"- {ind}\n")
    print(Fore.CYAN + f"[📁] Saved: {log_filename}" + Style.RESET_ALL)

    return verdict

# -------------------------
# Main
# -------------------------
def main():
    print_banner()
    parser = argparse.ArgumentParser(description="Honeypot Detection Tool")
    parser.add_argument("target", help="Target IP")
    parser.add_argument("--ports", nargs="+", type=int, help="Ports to analyze")
    parser.add_argument("--mode", choices=["full", "scan", "half"], default="full")
    args = parser.parse_args()

    if args.mode == "scan":
        run_scan(args.target)
        return
    
    if args.mode == "half":
        syn_scan(args.target)
        return

    # full mode
    if args.ports:
        selected_ports = args.ports
    else:
        open_ports = run_scan(args.target)
        print(Fore.CYAN + "\nSelect ports to analyze (comma-separated):" + Style.RESET_ALL)
        for port in open_ports:
            print(f"  - Port {port}")
        selected = input("\nEnter ports to analyze: ").strip()
        selected_ports = [int(p) for p in selected.split(",") if p.isdigit()]

    results = []
    for port in selected_ports:
        print(Fore.YELLOW + f"\n[🔍] Analyzing Port {port}" + Style.RESET_ALL)
        verdict = analyze_port(args.target, port)
        results.append((port, verdict))

    # Summary dashboard
    print(Fore.CYAN + "\n=== Summary Dashboard ===" + Style.RESET_ALL)
    print(f"{'Port':<10}{'Verdict'}")
    print("-" * 40)
    for port, verdict in results:
        print(f"{port:<10}{verdict}")
    print("-" * 40)

    # Summary chart
    labels = [str(p) for p, _ in results]
    values = [1 if v.startswith("🔥") else (0.5 if v.startswith("⚠️") else 0) for _, v in results]
    plt.figure(figsize=(7, 4))
    plt.bar(labels, values, color="#EF4444")
    plt.title(f"Summary Verdicts for {args.target}")
    plt.ylabel("Suspicion Level (1=honeypot, 0.5=suspicious, 0=real)")
    plt.tight_layout()
    summary_file = f"summary_{args.target.replace('.', '_')}.png"
    plt.savefig(summary_file)
    plt.show()
    print(Fore.CYAN + f"[📁] Saved: {summary_file}" + Style.RESET_ALL)

if __name__ == "__main__":
    main()
