"""Central configuration and detector thresholds for SentinelLite."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Web server and SocketIO streaming
HOST = "127.0.0.1"
PORT = 5000
BATCH_INTERVAL_MS = 100
BATCH_MAX_PACKETS = 50
PACKET_LOG_LIMIT = 200
STATS_INTERVAL_SEC = 1.0

# Persistence and data files
DB_PATH = str(BASE_DIR / "alerts.db")
EVIDENCE_DIR = str(BASE_DIR / "evidence")
EVIDENCE_MAX_BYTES = 200 * 1024 * 1024  # 200 MB cap
RAW_PCAP_BUFFER_SIZE = 5000
BLOCKLIST_PATH = str(BASE_DIR / "blocklist.txt")
FEODO_BLOCKLIST_PATH = str(BASE_DIR / "feodo_ips.txt")
BLOCKLIST_RELOAD_SECONDS = 43200  # 12 hours
FEODO_IP_BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
URLHAUS_HOSTFILE_URL = "https://urlhaus.abuse.ch/downloads/hostfile/"
URLHAUS_FALLBACK_URLS = (
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
    "https://raw.githubusercontent.com/curbengh/urlhaus-filter/master/urlhaus-filter-hosts.txt",
)

# Device discovery and DNS
RDNS_TIMEOUT_SEC = 0.4
RDNS_CACHE_MAX = 1024
EXTERNAL_DEST_MAX_NODES = 24
ARP_SWEEP_INTERVAL_SEC = 20
STALE_NODE_SEC = 15.0
STALE_FADE_SEC = 2.0

# Alert deduplication
ALERT_DEDUP_SECONDS = 60

# Detector thresholds
PORT_SCAN_CONFIG = {
    "distinct_ports_threshold": 15,
    "distinct_hosts_threshold": 15,
    "inbound_hosts_threshold": 3,
    "window_seconds": 10,
}

ARP_SPOOF_CONFIG = {
    "enabled": True,
    "cooldown_seconds": 300,  # 5 minutes per (attacker_mac, victim_ip)
}

CLEARTEXT_CREDS_CONFIG = {
    "ports": (80,),
    "field_names": ("password", "passwd", "pwd", "login", "token"),
}

MALICIOUS_DNS_CONFIG = {
    "reload_seconds": BLOCKLIST_RELOAD_SECONDS,
}

TRAFFIC_SPIKE_CONFIG = {
    "window_seconds": 30,
    "multiplier": 5.0,
    "min_baseline_bytes": 50_000,  # Avoid false positives on tiny idle keepalives
    "min_windows": 3,
}

THREAT_INTEL_CONFIG = {
    "refresh_seconds": 43200,  # 12 hours
    "feodo_path": FEODO_BLOCKLIST_PATH,
    "urlhaus_path": BLOCKLIST_PATH,
}

TLS_SNI_CONFIG = {
    "cache_ttl_seconds": 600,  # 10 minutes
    "cache_max_entries": 2048,
}

BEACONING_CONFIG = {
    "min_connections": 8,
    "max_cv": 0.10,  # std_dev < 10% of mean interval
    "min_mean_seconds": 5.0,
    "max_mean_seconds": 600.0,  # 10 minutes
    "max_timestamps_per_flow": 32,
    "allowlist_ports": (123,),  # NTP
    "allowlist_domains": (
        "pool.ntp.org",
        "time.windows.com",
        "time.google.com",
        "windowsupdate.com",
        "update.microsoft.com",
        "telemetry.microsoft.com",
        "vortex.data.microsoft.com",
        "settings-win.data.microsoft.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "1e100.net",
    ),
    "allowlist_orgs": ("Google", "Microsoft"),
}

DNS_TUNNELING_CONFIG = {
    "max_label_length": 40,
    "entropy_threshold": 3.8,
    "entropy_min_length": 14,
    "unique_subdomains_threshold": 100,
    "window_seconds": 60,
    "allowlist_domains": (
        "run.app",
        "github.io",
        "githubusercontent.com",
        "vscode.dev",
        "vscode-cdn.net",
        "visualstudio.com",
        "googleapis.com",
        "gstatic.com",
        "cloudfront.net",
        "akamaiedge.net",
        "azureedge.net",
        "amazonaws.com",
    ),
    "allowlist_prefixes": (
        "antigravity-ide-auto-updater",
    ),
}

MITRE_MAPPING = {
    "PORT_SCAN": {
        "id": "T1046",
        "name": "NETWORK SERVICE DISCOVERY",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "INBOUND_SCAN": {
        "id": "T1046",
        "name": "NETWORK SERVICE DISCOVERY",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "ARP_SPOOF": {
        "id": "T1557.002",
        "name": "ARP CACHE POISONING",
        "url": "https://attack.mitre.org/techniques/T1557/002/",
    },
    "CLEARTEXT_CREDENTIALS": {
        "id": "T1040",
        "name": "NETWORK SNIFFING",
        "url": "https://attack.mitre.org/techniques/T1040/",
    },
    "MALICIOUS_DNS": {
        "id": "T1071",
        "name": "APPLICATION LAYER PROTOCOL",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "THREAT_INTEL_IP": {
        "id": "T1071",
        "name": "APPLICATION LAYER PROTOCOL",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "BEACONING": {
        "id": "T1071",
        "name": "APPLICATION LAYER PROTOCOL",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "DNS_TUNNELING": {
        "id": "T1048",
        "name": "EXFILTRATION OVER ALTERNATIVE PROTOCOL",
        "url": "https://attack.mitre.org/techniques/T1048/",
    },
    "TRAFFIC_SPIKE": {
        "id": "T1030",
        "name": "DATA TRANSFER SIZE LIMITS",
        "url": "https://attack.mitre.org/techniques/T1030/",
    },
}
