# ⚡ SENTINEL — Full Spectrum Cyber Operations Platform

![Python](https://img.shields.io/badge/Python-3.x-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)
![ML](https://img.shields.io/badge/ML-IsolationForest-orange?style=flat-square)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-purple?style=flat-square)
![License](https://img.shields.io/badge/License-Educational-red?style=flat-square)

> ⚠️ **DISCLAIMER:** Built strictly for educational purposes and
> authorized lab environments only. Never use against systems
> you don't own or have explicit written permission to test.

---

## 🧠 What is SENTINEL?

SENTINEL is a **Full Spectrum Cyber Operations Platform** that
combines Red Team offensive capabilities with Blue Team defensive
monitoring into a single unified platform — something that doesn't
exist in commercial tools.

| Tool | Red Team | Blue Team | Threat Intel | ML Detection | Free |
|------|----------|-----------|--------------|-------------|------|
| Metasploit | ✅ | ❌ | ❌ | ❌ | ✅ |
| Cobalt Strike | ✅ | ❌ | ❌ | ❌ | ❌ $6k/yr |
| Splunk | ❌ | ✅ | ⚠️ | ⚠️ | ❌ |
| **SENTINEL** | ✅ | ✅ | ✅ | ✅ | ✅ |

---

## 🏗️ Architecture

╔════════════════════════════════════════════════╗
║              SENTINEL PLATFORM                 ║
╠══════════════════╦═════════════════════════════╣
║  🔴 RED TEAM     ║  🔵 BLUE TEAM               ║
║  Attack Sim      ║  Log Ingestor               ║
║  MITRE Mapper    ║  ML Anomaly Detector        ║
║  C2 Bridge       ║  Alert Engine               ║
║  Kill Chain      ║  IR Playbooks               ║
╠══════════════════╩═════════════════════════════╣
║         🟡 THREAT INTELLIGENCE CORE            ║
║  IOC Enricher  │  CVE Monitor  │  Hunt Queries ║
╠════════════════════════════════════════════════╣
║         🟣 UNIFIED WEB DASHBOARD               ║
║  Real-time alerts │ MITRE Heatmap │ Reports    ║
╚════════════════════════════════════════════════╝

---

## ✨ Features

### 🔴 Red Team Engine
- MITRE ATT&CK based attack simulator (6 techniques)
- Full kill chain simulation
- PyC2 C2 bridge integration
- Real-time attack terminal output

### 🔵 Blue Team Engine
- Multi-source log ingestor (auth.log, syslog, apache)
- **ML anomaly detection** using Isolation Forest
- Alert correlation and deduplication
- 3 automated IR playbooks

### 🟡 Threat Intelligence Core
- Multi-source IOC enrichment (VirusTotal + AbuseIPDB + OTX)
- NVD CVE feed monitoring (CVSS scoring)
- MITRE ATT&CK heatmap generation
- 8 pre-built threat hunting queries

### 🟣 Unified Dashboard
- Real-time stats and risk scoring
- Live alert feed
- MITRE ATT&CK heatmap visualization
- Activity log viewer
- PDF engagement report generator

---

## 🗂️ Project Structure


SENTINEL/
├── core/
│   ├── config.py              # Platform configuration
│   ├── database.py            # SQLite unified data store
│   └── logger.py              # Centralized logging
├── red_team/
│   ├── attack_simulator.py    # MITRE ATT&CK attack simulator
│   └── c2_bridge.py           # PyC2 framework bridge
├── blue_team/
│   ├── log_ingestor.py        # Multi-source log parser
│   ├── anomaly_detector.py    # ML Isolation Forest detector
│   ├── alert_engine.py        # Alert correlation engine
│   └── ir_playbooks.py        # Automated IR playbooks
├── threat_intel/
│   ├── ioc_enricher.py        # Multi-source IOC enrichment
│   ├── cve_monitor.py         # NVD CVE feed monitor
│   ├── mitre_mapper.py        # ATT&CK heatmap generator
│   └── hunt_queries.py        # Threat hunting library
├── dashboard/
│   ├── app.py                 # Main Flask application
│   └── templates/             # Web UI templates
├── logs/                      # Auto-generated activity logs
├── requirements.txt
└── README.md

---

## ⚙️ Installation

### 1. Clone repository
```bash
git clone https://github.com/tejaslokare001/SENTINEL.git
cd SENTINEL
```

### 2. Install dependencies
```bash
pip3 install -r requirements.txt
```

### 3. Configure API keys
```bash
cp .env.example .env
nano .env
# Add: VT_API_KEY, ABUSE_API_KEY, OTX_API_KEY
```

### 4. Launch SENTINEL
```bash
python3 dashboard/app.py
```

### 5. Open dashboard

http://127.0.0.1:9090

---

## 🗺️ MITRE ATT&CK Coverage

| ID | Name | Tactic |
|----|------|--------|
| T1059 | Command Execution | Execution |
| T1078 | Valid Accounts | Initial Access |
| T1082 | System Discovery | Discovery |
| T1049 | Network Discovery | Discovery |
| T1057 | Process Discovery | Discovery |
| T1046 | Network Scan | Discovery |
| T1110 | Brute Force | Credential Access |
| T1053 | Scheduled Task | Persistence |
| T1071 | App Layer Protocol | C2 |
| T1136 | Create Account | Persistence |

---

## 📦 Dependencies

flask
scikit-learn
numpy
pandas
requests
cryptography
colorama
reportlab
python-dotenv
schedule

---

## 👨‍💻 Author

**Tejas Lokare**
SOC Analyst | Red Teamer | Cybersecurity Professional

- 📧 Lokaretejas122@gmail.com
- 🔗 [LinkedIn](https://www.linkedin.com/in/tejas-lokare-b18388299/)
- 🐙 [GitHub](https://github.com/tejaslokare001)

---

> *"Think like an attacker. Defend like an analyst."*
