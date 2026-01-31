import socket
import re 
from dataclasses import dataclass, asdict

SSH_BANNER_REGEX = re.compile(r"^SSH-(?P<proto>\d+\.\d+)-(?P<software>[^\s]+)(?:\s(?P<comments>.*))?$")

KNOWN_HONEYPOT_KEYWORDS = [
    "cowrie", "kippo", "honeypot"
]
COMMON_SSH_SOFTWARE_PREFIXES = [
    "OpenSSH_", "dropbear_", "libssh", "tinyssh"
]

@dataclass
class BannerResult:
    suspicious: bool
    reason: str
    banner: str
    proto: str | None = None
    software: str | None = None
    comments: str | None = None
    indicators: list[str] | None = None

def _safe_decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").strip("\r\n")

def get_banner(target_ip: str, port: int = 22, timeout: float = 3.0) -> dict:
    indicators: list[str] = []
    banner = ""
    
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            raw = s.recv(256)
            banner = _safe_decode(raw)

    except socket.timeout:
        return asdict(
            BannerResult(
                suspicious=True,
                reason="Timeout while waiting for SSH banner",
                banner=banner,
                indicators=["no_banner_timeout"],
            )
        )
    except ConnectionRefusedError:
        return asdict(
            BannerResult(
                suspicious=True,
                reason="Connection refused on port 22 (or given port)",
                banner=banner,
                indicators=["connection_refused"],
            )
        )
    except OSError as e:
        return asdict(
            BannerResult(
                suspicious=True,
                reason=f"Socket error: {type(e).__name__}",
                banner=banner,
                indicators=["socket_error"],
            )
        )
    
    if not banner:
        indicators.append("empty_banner")
        return asdict(
            BannerResult(
                suspicious=True,
                reason="Empty banner received",
                banner=banner,
                indicators=indicators,
            )
        )

    if not banner.startswith("SSH-"):
        indicators.append("not_ssh_banner")
        return asdict(
            BannerResult(
                suspicious=True,
                reason="Banner does not start with 'SSH-'",
                banner=banner,
                indicators=indicators,
            )
        )
    lower = banner.lower()

    for kw in KNOWN_HONEYPOT_KEYWORDS:
        if kw in lower:
            indicators.append(f"keyword:{kw}")
    m = SSH_BANNER_REGEX.match(banner)

    if not m:
        indicators.append("nonstandard_format")
        return asdict(
            BannerResult(
                suspicious=True,
                reason="Non-standard SSH banner format",
                banner=banner,
                indicators=indicators,
            )
        )

    proto = m.group("proto")
    software = m.group("software")
    comments = m.group("comments")

    if len(banner) > 200:
        indicators.append("banner_too_long")

    if not any(software.startswith(p) for p in COMMON_SSH_SOFTWARE_PREFIXES):
        indicators.append("uncommon_software_string")

    suspicious = any(i.startswith("keyword:") for i in indicators) or (
        "nonstandard_format" in indicators
    )

    if any(i.startswith("keyword:") for i in indicators):
        reason = "Known honeypot keyword found in banner"
    elif "nonstandard_format" in indicators:
        reason = "Banner format is non-standard"
    elif "uncommon_software_string" in indicators:
        reason = "Uncommon SSH software string (needs correlation)"
    else:
        reason = "Standard SSH banner"

    return asdict(
        BannerResult(
            suspicious=suspicious,
            reason=reason,
            banner=banner,
            proto=proto,
            software=software,
            comments=comments,
            indicators=indicators,
        )
    )

if __name__ == "__main__":
    import sys
    import json

    ip = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    print(json.dumps(get_banner(ip), indent=2))
