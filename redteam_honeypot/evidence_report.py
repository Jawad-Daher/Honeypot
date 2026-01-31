#!/usr/bin/env python3
import argparse
import matplotlib.pyplot as plt
from banner_fingerprint import get_banner
from timing_analyzer import measure_timing

def correlate_indicators(banner_data, timing_data):
    indicators = []

    if banner_data.get("suspicious"):
        indicators.append("Banner")
    if timing_data.get("suspicious"):
        indicators.append("Timing")

    # Decision logic
    if len(indicators) >= 2:
        verdict = "🔥 High probability honeypot"
    elif len(indicators) == 1:
        verdict = "⚠️ Suspicious system"
    else:
        verdict = "✅ Likely real system"

    return verdict, indicators

def main():
    # CLI arguments
    parser = argparse.ArgumentParser(description="Evidence-based Honeypot Detector")
    parser.add_argument("--ip", required=True, help="Target IP address")
    parser.add_argument("--port", type=int, default=22, help="Target port (default 22)")
    args = parser.parse_args()

    target_ip = args.ip
    port = args.port

    print(f"\n🔍 Collecting evidence for {target_ip}:{port} ...")

    # Run modules
    banner_data = get_banner(target_ip, port)
    timing_data = measure_timing(target_ip, port)

    # Correlate results
    verdict, indicators = correlate_indicators(banner_data, timing_data)

    # Print results
    print(f"\nVerdict: {verdict}")
    print("Evidence:")
    print(f" - Banner: {banner_data.get('reason')}")
    print(f" - Timing: {timing_data.get('reason')} (variance: {timing_data.get('variance')})")

    # Bar chart of indicators
    labels = ["Banner", "Timing", "Auth"]
    values = [
        1 if "Banner" in indicators else 0,
        1 if "Timing" in indicators else 0,
        0  # Auth not yet integrated
    ]
    plt.figure(figsize=(6, 4))
    plt.bar(labels, values, color="#EF4444")
    plt.title(f"Suspicion Indicators for {target_ip}:{port}")
    plt.ylabel("Flagged (1=yes)")
    plt.tight_layout()
    plt.savefig("evidence_verdict.png")
    plt.show()
    print("📁 Saved: evidence_verdict.png")

    # Pie chart of verdict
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
    plt.savefig("evidence_pie.png")
    plt.show()
    print("📁 Saved: evidence_pie.png")

if __name__ == "__main__":
    main()
