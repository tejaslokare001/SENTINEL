"""
SENTINEL — Automated IR Playbooks
Automated incident response actions for lab environments
"""

import os
import sys
import subprocess
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import insert_alert, get_connection

class IRPlaybooks:

    def __init__(self):
        self.actions_taken = []

    def _record_action(self, action, result):
        self.actions_taken.append({
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "action":    action,
            "result":    result
        })
        log(f"IR Action: {action} → {result}", "BLUE", "IRPlaybooks")

    # ══════════════════════════════════════════════════════
    #  PLAYBOOK 1: BRUTE FORCE RESPONSE
    # ══════════════════════════════════════════════════════

    def playbook_brute_force(self, source_ip=None):
        """
        Automated response to brute force attack.
        Lab-safe — only logs and recommends actions.
        """
        log("Executing Brute Force Response Playbook", "ALERT", "IRPlaybooks")
        steps = []

        # Step 1: Identify attacking IP
        steps.append("1. Identified attacking IP: " +
                     (source_ip or "192.168.56.200 (simulated)"))
        self._record_action("Identified attacker IP", source_ip or "simulated")

        # Step 2: Check current connections
        r = subprocess.run("ss -tn | grep ESTABLISHED",
                          shell=True, capture_output=True, text=True)
        steps.append(f"2. Active connections:\n{r.stdout[:200] or 'None found'}")
        self._record_action("Checked active connections", r.stdout[:100])

        # Step 3: Check failed login count
        r2 = subprocess.run(
            "lastb 2>/dev/null | head -10 || echo 'lastb not available'",
            shell=True, capture_output=True, text=True
        )
        steps.append(f"3. Recent failed logins:\n{r2.stdout[:200]}")
        self._record_action("Checked failed logins", r2.stdout[:100])

        # Step 4: Recommend containment
        steps.append(
            "4. RECOMMENDED ACTIONS:\n"
            "   → Block IP with: sudo iptables -A INPUT -s "
            f"{source_ip or '192.168.56.200'} -j DROP\n"
            "   → Alert SOC team\n"
            "   → Review auth.log for full timeline\n"
            "   → Reset compromised credentials"
        )

        # Step 5: Log incident
        insert_alert(
            "HIGH", "Incident Response",
            "Brute Force IR Playbook Executed",
            "\n".join(steps),
            "IRPlaybooks", source_ip or "192.168.56.200", "T1110"
        )

        return {
            "playbook":  "Brute Force Response",
            "steps":     steps,
            "actions":   len(steps),
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    # ══════════════════════════════════════════════════════
    #  PLAYBOOK 2: SUSPICIOUS USER RESPONSE
    # ══════════════════════════════════════════════════════

    def playbook_suspicious_user(self, username="backdoor"):
        """Response to suspicious/backdoor user detection."""
        log(f"Executing Suspicious User Playbook for: {username}",
            "ALERT", "IRPlaybooks")
        steps = []

        # Step 1: Check if user exists
        r = subprocess.run(f"id {username} 2>/dev/null",
                          shell=True, capture_output=True, text=True)
        user_exists = r.returncode == 0
        steps.append(f"1. User '{username}' exists: {user_exists}\n"
                    f"   Details: {r.stdout.strip() or 'Not found'}")

        # Step 2: Check login history
        r2 = subprocess.run(f"last {username} 2>/dev/null | head -5",
                           shell=True, capture_output=True, text=True)
        steps.append(f"2. Login history:\n{r2.stdout[:200] or 'No history'}")

        # Step 3: Check processes owned by user
        r3 = subprocess.run(
            f"ps aux | grep {username} | grep -v grep",
            shell=True, capture_output=True, text=True
        )
        steps.append(f"3. Running processes:\n{r3.stdout[:200] or 'None'}")

        # Step 4: Recommend actions
        steps.append(
            "4. RECOMMENDED ACTIONS:\n"
            f"   → Lock account: sudo passwd -l {username}\n"
            f"   → Review: sudo grep {username} /var/log/auth.log\n"
            f"   → Delete if unauthorized: sudo userdel -r {username}\n"
            "   → Document in incident report"
        )

        insert_alert(
            "HIGH", "Incident Response",
            f"Suspicious User IR Playbook — {username}",
            "\n".join(steps),
            "IRPlaybooks", "", "T1136"
        )

        return {
            "playbook":  "Suspicious User Response",
            "username":  username,
            "steps":     steps,
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    # ══════════════════════════════════════════════════════
    #  PLAYBOOK 3: MALWARE DETECTION RESPONSE
    # ══════════════════════════════════════════════════════

    def playbook_malware_detection(self):
        """Response to potential malware/C2 activity."""
        log("Executing Malware Detection Playbook", "ALERT", "IRPlaybooks")
        steps = []

        # Step 1: Check suspicious connections
        r = subprocess.run(
            "ss -tnp | grep -v LISTEN | grep -v '127.0.0'",
            shell=True, capture_output=True, text=True
        )
        steps.append(f"1. External connections:\n{r.stdout[:300] or 'None found'}")

        # Step 2: Check crontab for persistence
        r2 = subprocess.run("crontab -l 2>/dev/null",
                           shell=True, capture_output=True, text=True)
        steps.append(f"2. Crontab entries:\n{r2.stdout[:200] or 'No entries'}")

        # Step 3: Check for unusual processes
        r3 = subprocess.run(
            "ps aux --sort=-%cpu | head -10",
            shell=True, capture_output=True, text=True
        )
        steps.append(f"3. Top CPU processes:\n{r3.stdout[:300]}")

        # Step 4: Check listening ports
        r4 = subprocess.run("ss -tlnp",
                           shell=True, capture_output=True, text=True)
        steps.append(f"4. Listening ports:\n{r4.stdout[:300]}")

        # Step 5: Recommendations
        steps.append(
            "5. RECOMMENDED ACTIONS:\n"
            "   → Isolate system from network\n"
            "   → Capture memory image for forensics\n"
            "   → Hash and preserve suspicious files\n"
            "   → Escalate to IR team immediately\n"
            "   → Begin chain of custody documentation"
        )

        insert_alert(
            "CRITICAL", "Incident Response",
            "Malware Detection IR Playbook Executed",
            "\n".join(steps),
            "IRPlaybooks", "", "T1071"
        )

        return {
            "playbook":  "Malware Detection Response",
            "steps":     steps,
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    # ══════════════════════════════════════════════════════
    #  AUTO TRIAGE
    # ══════════════════════════════════════════════════════

    def auto_triage(self, alert_category):
        """Automatically select and run appropriate playbook."""
        log(f"Auto-triaging: {alert_category}", "BLUE", "IRPlaybooks")
        mapping = {
            "Credential Access": self.playbook_brute_force,
            "Anomaly Detection": self.playbook_brute_force,
            "C2 Activity":       self.playbook_malware_detection,
            "Persistence":       self.playbook_suspicious_user,
        }
        func = mapping.get(alert_category)
        if func:
            return func()
        return {"message": f"No playbook for category: {alert_category}"}
