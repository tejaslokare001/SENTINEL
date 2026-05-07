"""
SENTINEL — Threat Hunting Query Library
Pre-built hunting queries mapped to MITRE ATT&CK
"""

import os
import sys
import subprocess
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import insert_alert

class HuntQueries:

    # ══════════════════════════════════════════════════════
    #  QUERY LIBRARY
    # ══════════════════════════════════════════════════════

    QUERIES = {
        "HQ-001": {
            "name":      "Brute Force Detection",
            "mitre":     "T1110",
            "tactic":    "Credential Access",
            "hypothesis":"Attacker is performing brute force against SSH",
            "command":   "grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -20 || echo 'No auth.log found'",
            "threshold": 5,
            "severity":  "HIGH"
        },
        "HQ-002": {
            "name":      "New User Account Creation",
            "mitre":     "T1136",
            "tactic":    "Persistence",
            "hypothesis":"Attacker created backdoor user account",
            "command":   "grep 'new user' /var/log/auth.log 2>/dev/null | tail -10 || echo 'No new users found'",
            "threshold": 1,
            "severity":  "HIGH"
        },
        "HQ-003": {
            "name":      "Suspicious Crontab Entries",
            "mitre":     "T1053",
            "tactic":    "Persistence",
            "hypothesis":"Attacker installed persistence via crontab",
            "command":   "crontab -l 2>/dev/null && cat /etc/cron* 2>/dev/null | head -20",
            "threshold": 1,
            "severity":  "MEDIUM"
        },
        "HQ-004": {
            "name":      "Unusual Outbound Connections",
            "mitre":     "T1071",
            "tactic":    "Command and Control",
            "hypothesis":"Compromised host beaconing to C2 server",
            "command":   "ss -tnp | grep ESTABLISHED | grep -v '127.0.0' | head -20",
            "threshold": 1,
            "severity":  "HIGH"
        },
        "HQ-005": {
            "name":      "SUID Binary Discovery",
            "mitre":     "T1548",
            "tactic":    "Privilege Escalation",
            "hypothesis":"Attacker searching for SUID binaries for privesc",
            "command":   "find /usr/bin /usr/sbin -perm -4000 2>/dev/null | head -20",
            "threshold": 1,
            "severity":  "MEDIUM"
        },
        "HQ-006": {
            "name":      "Sensitive File Access",
            "mitre":     "T1083",
            "tactic":    "Discovery",
            "hypothesis":"Attacker enumerating sensitive files",
            "command":   "find /etc -name 'shadow' -o -name 'passwd' -o -name 'sudoers' 2>/dev/null",
            "threshold": 1,
            "severity":  "MEDIUM"
        },
        "HQ-007": {
            "name":      "Listening Services Discovery",
            "mitre":     "T1046",
            "tactic":    "Discovery",
            "hypothesis":"Attacker scanning for open ports and services",
            "command":   "ss -tlnp",
            "threshold": 1,
            "severity":  "LOW"
        },
        "HQ-008": {
            "name":      "Root Login Detection",
            "mitre":     "T1078",
            "tactic":    "Initial Access",
            "hypothesis":"Direct root login detected — policy violation",
            "command":   "grep 'session opened for user root' /var/log/auth.log 2>/dev/null | tail -10 || echo 'No root sessions found'",
            "threshold": 1,
            "severity":  "HIGH"
        },
    }

    # ══════════════════════════════════════════════════════
    #  EXECUTE HUNTS
    # ══════════════════════════════════════════════════════

    def run_query(self, query_id):
        """Execute a single hunt query."""
        query = self.QUERIES.get(query_id)
        if not query:
            return {"error": f"Query {query_id} not found"}

        log(f"Running hunt: {query['name']} ({query['mitre']})",
            "BLUE", "HuntQueries")

        try:
            r = subprocess.run(
                query["command"], shell=True,
                capture_output=True, text=True, timeout=15
            )
            output    = r.stdout.strip() or r.stderr.strip() or "No output"
            hit_count = len([
                l for l in output.split("\n")
                if l.strip() and "not found" not in l.lower()
                and "no " not in l.lower()
            ])

            is_hit = hit_count >= query["threshold"]

            if is_hit:
                insert_alert(
                    query["severity"],
                    "Threat Hunting",
                    f"Hunt Hit: {query['name']}",
                    f"Hypothesis: {query['hypothesis']}\n\n"
                    f"Results:\n{output[:500]}",
                    "HuntQueries", "", query["mitre"]
                )
                log(f"HIT: {query['name']} — {hit_count} indicators found",
                    "ALERT", "HuntQueries")
            else:
                log(f"MISS: {query['name']} — clean", "SUCCESS", "HuntQueries")

            return {
                "query_id":   query_id,
                "name":       query["name"],
                "mitre":      query["mitre"],
                "tactic":     query["tactic"],
                "hypothesis": query["hypothesis"],
                "output":     output[:500],
                "hit_count":  hit_count,
                "is_hit":     is_hit,
                "severity":   query["severity"]
            }

        except subprocess.TimeoutExpired:
            return {"error": "Query timed out", "query_id": query_id}
        except Exception as e:
            return {"error": str(e), "query_id": query_id}

    def run_all_hunts(self):
        """Execute all hunt queries."""
        log("="*50, "BLUE", "HuntQueries")
        log("STARTING FULL THREAT HUNT", "BLUE", "HuntQueries")
        log("="*50, "BLUE", "HuntQueries")

        results = []
        hits    = 0
        misses  = 0

        for qid in self.QUERIES:
            result = self.run_query(qid)
            results.append(result)
            if result.get("is_hit"):
                hits += 1
            else:
                misses += 1

        summary = {
            "total":   len(results),
            "hits":    hits,
            "misses":  misses,
            "results": results
        }

        log(f"Hunt complete: {hits} hits / {misses} misses", "SUCCESS", "HuntQueries")
        return summary

    def get_queries_list(self):
        """Return list of all available queries."""
        return [
            {
                "id":         qid,
                "name":       q["name"],
                "mitre":      q["mitre"],
                "tactic":     q["tactic"],
                "hypothesis": q["hypothesis"],
                "severity":   q["severity"]
            }
            for qid, q in self.QUERIES.items()
        ]
