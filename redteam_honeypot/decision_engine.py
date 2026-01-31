def aggregate_and_verdict(results: dict):
    print(Fore.CYAN + "\n⚖️  Decision Engine Analysis" + Style.RESET_ALL)
    score = 0
    module_scores = {}
    port_suspicions = []

    # Banner check
    banner = results.get("banner", {})
    if banner.get("suspicious"):
        module_scores["Banner"] = 50
        score += 50
        port_suspicions.append("🚨 Port 22 (banner refused)")
    else:
        module_scores["Banner"] = 0

    # Timing check
    timing = results.get("timing", {})
    if timing.get("suspicious"):
        module_scores["Timing"] = 30
        score += 30
        port_suspicions.append("⏱ Timing anomalies detected")
    else:
        module_scores["Timing"] = 0

    # Scanner check
    scan = results.get("scan", [])
    if scan:
        module_scores["Scanner"] = 20
        score += 20
        for port, service in scan:
            if port in [21, 23, 2222]:
                port_suspicions.append(f"🔍 Port {port} ({service}) flagged")
    else:
        module_scores["Scanner"] = 0

    # Verdict
    if score >= 70:
        verdict = "🔥 High probability honeypot"
    elif score >= 40:
        verdict = "⚠️ Suspicious system"
    else:
        verdict = "✅ Likely real system"
    percent = min(100, score)

    # Print verdict
    print(Fore.GREEN + f"\nVerdict: {verdict}" + Style.RESET_ALL)
    print(Fore.YELLOW + f"Confidence: {percent}% | Score: {score}" + Style.RESET_ALL)

    # Suspicious ports
    if port_suspicions:
        print(Fore.RED + "\nSuspicious Indicators:" + Style.RESET_ALL)
        for p in port_suspicions:
            print(Fore.RED + f"   {p}" + Style.RESET_ALL)

    # Visualization
    if VIS_ENABLED:
        # Module contribution bar chart
        plt.figure(figsize=(7, 4))
        plt.bar(module_scores.keys(), module_scores.values(),
                color=["#EF4444", "#F59E0B", "#3B82F6"])
        plt.title("Module Contribution to Honeypot Score")
        plt.ylabel("Score")
        plt.tight_layout()
        plt.savefig("hdt_module_scores.png")
        plt.show()

        # Confidence pie chart
        plt.figure(figsize=(5, 5))
        plt.pie([percent, 100 - percent],
                labels=["Suspicious", "Uncertain"],
                colors=["#EF4444", "#9CA3AF"],
                autopct="%1.1f%%",
                startangle=90)
        plt.title("Confidence Breakdown")
        plt.tight_layout()
        plt.savefig("hdt_confidence_pie.png")
        plt.show()

        # Confidence bar (extra visualization)
        plt.figure(figsize=(6, 1.5))
        plt.barh(["Confidence"], [percent], color="#EF4444")
        plt.xlim(0, 100)
        plt.title("Honeypot Confidence %")
        plt.tight_layout()
        plt.savefig("hdt_confidence_bar.png")
        plt.show()

        print(Fore.CYAN + "\n[📁] Saved: hdt_module_scores.png, hdt_confidence_pie.png, hdt_confidence_bar.png" + Style.RESET_ALL)
