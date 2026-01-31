import socket
import time
import statistics
from typing import Dict, List


def _connect_once(target_ip: str, port: int, timeout: float = 2.0) -> float | None:
    """
    Perform a single TCP connection and return response time in seconds.
    Returns None if connection fails.
    """
    try:
        start = time.perf_counter()
        with socket.create_connection((target_ip, port), timeout=timeout):
            pass
        end = time.perf_counter()
        return end - start
    except Exception:
        return None


def measure_timing(
    target_ip: str,
    port: int = 22,
    attempts: int = 7,
    timeout: float = 2.0
) -> Dict:
    """
    Measure TCP connection timing and detect honeypot-like behavior
    using RELATIVE statistical analysis.

    Detection logic:
    - Very low variance relative to mean  -> scripted / emulated
    - Extremely high jitter                -> artificial delays
    """

    response_times: List[float] = []

    print("\n  Timing analysis started")
    print("-" * 50)

    for i in range(attempts):
        rt = _connect_once(target_ip, port, timeout)
        if rt is not None:
            response_times.append(rt)
            print(f"Attempt {i+1}: connected ({rt:.6f} s)")
        else:
            print(f"Attempt {i+1}: failed")

        time.sleep(0.15)

    print("-" * 50)

    if len(response_times) < 4:
        return {
            "suspicious": False,
            "reason": "Insufficient timing data",
            "mean": None,
            "variance": None,
            "cv": None,
            "samples": response_times
        }

    mean_rt = statistics.mean(response_times)
    variance_rt = statistics.variance(response_times)
    std_rt = statistics.stdev(response_times)


    cv = std_rt / mean_rt if mean_rt > 0 else 0



    suspicious = False
    reason = "Normal timing behavior"

    # Extremely consistent → scripted / emulated
    if cv < 0.05:
        suspicious = True
        reason = "Extremely low timing variance (scripted / emulated behavior)"

    # Extremely unstable → artificial jitter
    elif cv > 0.80:
        suspicious = True
        reason = "Excessive timing jitter (artificial delay simulation)"

    return {
        "suspicious": suspicious,
        "reason": reason,
        "mean": round(mean_rt, 6),
        "variance": round(variance_rt, 8),
        "cv": round(cv, 4),
        "samples": [round(t, 6) for t in response_times]
    }


def main():
    print("=== Improved SSH Timing Analyzer ===")

    while True:
        target = input("\nEnter target IP or hostname (or 'q' to quit): ").strip()
        if target.lower() == "q":
            print("Exiting...")
            break

        try:
            socket.gethostbyname(target)
        except socket.gaierror:
            print("Invalid IP address or hostname.")
            continue

        result = measure_timing(target)

        print("\n Analysis Result")
        print("----------------------------")
        print(f"Suspicious : {result['suspicious']}")
        print(f"Reason     : {result['reason']}")
        print(f"Mean       : {result['mean']}")
        print(f"Variance   : {result['variance']}")
        print(f"CV         : {result['cv']}")
        print(f"Samples    : {result['samples']}")
        print("----------------------------")


if __name__ == "__main__":
    main()
