"""
SENTINEL — Full Spectrum Cyber Operations Platform
Configuration Module
Author: Tejas Lokare
"""

import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # ── Platform ───────────────────────────────────────────
    PLATFORM_NAME    = "SENTINEL"
    VERSION          = "1.0.0"
    AUTHOR           = "Tejas Lokare"
    PORT             = 9090

    # ── Database ───────────────────────────────────────────
    BASE_DIR         = os.path.dirname(os.path.dirname(__file__))
    DB_PATH          = os.path.join(BASE_DIR, "sentinel.db")

    # ── API Keys (from .env) ───────────────────────────────
    VT_API_KEY       = os.getenv("VT_API_KEY",    "")
    ABUSE_API_KEY    = os.getenv("ABUSE_API_KEY",  "")
    OTX_API_KEY      = os.getenv("OTX_API_KEY",    "")

    # ── Alert Thresholds ───────────────────────────────────
    ANOMALY_THRESHOLD     = 0.6   # ML anomaly score threshold
    HIGH_RISK_IOC_SCORE   = 70    # IOC threat score for HIGH alert
    MEDIUM_RISK_IOC_SCORE = 40    # IOC threat score for MEDIUM

    # ── Log Sources ────────────────────────────────────────
    LOG_SOURCES = [
        "/var/log/auth.log",
        "/var/log/syslog",
        "/var/log/apache2/access.log",
    ]

    # ── MITRE ATT&CK Techniques ────────────────────────────
    MITRE_TECHNIQUES = {
        "T1059": {"name": "Command Execution",     "tactic": "Execution"},
        "T1078": {"name": "Valid Accounts",        "tactic": "Initial Access"},
        "T1003": {"name": "Credential Dumping",    "tactic": "Credential Access"},
        "T1566": {"name": "Phishing",              "tactic": "Initial Access"},
        "T1071": {"name": "App Layer Protocol",    "tactic": "C2"},
        "T1573": {"name": "Encrypted Channel",     "tactic": "C2"},
        "T1082": {"name": "System Discovery",      "tactic": "Discovery"},
        "T1053": {"name": "Scheduled Task",        "tactic": "Persistence"},
        "T1083": {"name": "File Discovery",        "tactic": "Discovery"},
        "T1110": {"name": "Brute Force",           "tactic": "Credential Access"},
        "T1190": {"name": "Exploit Public App",    "tactic": "Initial Access"},
        "T1046": {"name": "Network Scan",          "tactic": "Discovery"},
    }
