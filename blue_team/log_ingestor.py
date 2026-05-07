"""
SENTINEL — Log Ingestor
Parses multiple log sources and feeds into detection engine
"""

import os
import re
import sys
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import get_connection

class LogIngestor:

    def __init__(self):
        self.parsed_events = []

    # ══════════════════════════════════════════════════════
    #  PARSERS
    # ══════════════════════════════════════════════════════

    def parse_auth_log(self, filepath="/var/log/auth.log"):
        """Parse SSH/auth log for suspicious events."""
        events = []
        patterns = {
            "FAILED_LOGIN":    r"Failed password for (\S+) from ([\d.]+)",
            "ACCEPTED_LOGIN":  r"Accepted password for (\S+) from ([\d.]+)",
            "INVALID_USER":    r"Invalid user (\S+) from ([\d.]+)",
            "ROOT_LOGIN":      r"session opened for user root",
            "SUDO_COMMAND":    r"sudo:.*COMMAND=(.*)",
            "NEW_USER":        r"useradd.*new user: name=(\S+)",
        }

        if not os.path.exists(filepath):
            log(f"Auth log not found: {filepath} — using demo data", "WARN", "LogIngestor")
            return self._generate_demo_auth_events()

        try:
            with open(filepath, "r", errors="replace") as f:
                lines = f.readlines()[-500:]  # Last 500 lines

            for line in lines:
                for event_type, pattern in patterns.items():
                    match = re.search(pattern, line)
                    if match:
                        events.append({
                            "timestamp":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "source":     "auth.log",
                            "event_type": event_type,
                            "raw_log":    line.strip(),
                            "details":    match.groups()
                        })
                        break

            log(f"Parsed {len(events)} events from auth.log", "SUCCESS", "LogIngestor")
            return events
        except Exception as e:
            log(f"Auth log parse error: {e}", "ERROR", "LogIngestor")
            return self._generate_demo_auth_events()

    def _generate_demo_auth_events(self):
        """Generate realistic demo events for lab use."""
        log("Generating demo auth events for lab", "INFO", "LogIngestor")
        now = datetime.datetime.now()
        events = []

        demo_data = [
            ("FAILED_LOGIN",   "Failed password for admin from 192.168.56.200",    ("admin",  "192.168.56.200")),
            ("FAILED_LOGIN",   "Failed password for root from 192.168.56.200",     ("root",   "192.168.56.200")),
            ("FAILED_LOGIN",   "Failed password for user from 192.168.56.200",     ("user",   "192.168.56.200")),
            ("FAILED_LOGIN",   "Failed password for admin from 192.168.56.200",    ("admin",  "192.168.56.200")),
            ("FAILED_LOGIN",   "Failed password for admin from 192.168.56.200",    ("admin",  "192.168.56.200")),
            ("INVALID_USER",   "Invalid user hacker from 10.0.0.5",                ("hacker", "10.0.0.5")),
            ("ACCEPTED_LOGIN", "Accepted password for kali from 192.168.56.101",   ("kali",   "192.168.56.101")),
            ("ROOT_LOGIN",     "session opened for user root by kali",             ()),
            ("SUDO_COMMAND",   "sudo: kali COMMAND=/usr/bin/nmap",                 ("/usr/bin/nmap",)),
            ("NEW_USER",       "useradd: new user: name=backdoor",                 ("backdoor",)),
        ]

        for i, (etype, raw, details) in enumerate(demo_data):
            ts = (now - datetime.timedelta(minutes=len(demo_data)-i))
            events.append({
                "timestamp":  ts.strftime("%Y-%m-%d %H:%M:%S"),
                "source":     "auth.log",
                "event_type": etype,
                "raw_log":    raw,
                "details":    details
            })

        return events

    def parse_syslog(self, filepath="/var/log/syslog"):
        """Parse syslog for suspicious system events."""
        events = []
        patterns = {
            "CRON_JOB":    r"CRON.*CMD\s+\((.+)\)",
            "OOM_KILL":    r"Out of memory.*Kill process",
            "USB_CONNECT": r"usb.*new.*device",
            "IPTABLES":    r"iptables.*DROPPED",
        }

        if not os.path.exists(filepath):
            log("Syslog not found — skipping", "WARN", "LogIngestor")
            return []

        try:
            with open(filepath, "r", errors="replace") as f:
                lines = f.readlines()[-200:]

            for line in lines:
                for etype, pattern in patterns.items():
                    if re.search(pattern, line, re.IGNORECASE):
                        events.append({
                            "timestamp":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "source":     "syslog",
                            "event_type": etype,
                            "raw_log":    line.strip(),
                            "details":    ()
                        })
                        break
            return events
        except Exception as e:
            log(f"Syslog parse error: {e}", "ERROR", "LogIngestor")
            return []

    def parse_apache_log(self, filepath="/var/log/apache2/access.log"):
        """Parse Apache access log for web attacks."""
        events = []
        attack_patterns = {
            "SQL_INJECTION":   r"(union|select|insert|drop|'--|1=1)",
            "XSS_ATTEMPT":     r"(<script|alert\(|javascript:)",
            "DIR_TRAVERSAL":   r"(\.\./|\.\.\\)",
            "SCANNER":         r"(nikto|sqlmap|nmap|masscan|burp)",
            "BRUTE_FORCE":     r"(wp-login|admin/login|\.php\?pass)",
        }

        if not os.path.exists(filepath):
            log("Apache log not found — skipping", "WARN", "LogIngestor")
            return []

        try:
            with open(filepath, "r", errors="replace") as f:
                lines = f.readlines()[-300:]

            for line in lines:
                for etype, pattern in attack_patterns.items():
                    if re.search(pattern, line, re.IGNORECASE):
                        events.append({
                            "timestamp":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "source":     "apache",
                            "event_type": etype,
                            "raw_log":    line.strip()[:200],
                            "details":    ()
                        })
                        break
            return events
        except Exception as e:
            log(f"Apache log parse error: {e}", "ERROR", "LogIngestor")
            return []

    # ══════════════════════════════════════════════════════
    #  STORE EVENTS
    # ══════════════════════════════════════════════════════

    def store_events(self, events):
        """Store parsed events in database."""
        if not events:
            return 0
        conn = get_connection()
        count = 0
        for e in events:
            conn.execute("""
                INSERT INTO log_events
                (timestamp, source, event_type, raw_log)
                VALUES (?,?,?,?)
            """, (
                e["timestamp"], e["source"],
                e["event_type"], e["raw_log"]
            ))
            count += 1
        conn.commit()
        conn.close()
        return count

    def ingest_all(self):
        """Ingest from all log sources."""
        log("Starting full log ingestion...", "BLUE", "LogIngestor")
        all_events = []
        all_events += self.parse_auth_log()
        all_events += self.parse_syslog()
        all_events += self.parse_apache_log()

        stored = self.store_events(all_events)
        log(f"Ingested {stored} events total", "SUCCESS", "LogIngestor")
        return all_events
