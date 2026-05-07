"""
SENTINEL — MITRE ATT&CK Mapper
Maps detected techniques to ATT&CK framework
Generates heatmap data for dashboard
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.config   import Config
from core.logger   import log
from core.database import get_connection

class MITREMapper:

    # Full ATT&CK tactic order
    TACTICS = [
        "Reconnaissance",
        "Resource Development",
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Command and Control",
        "Exfiltration",
        "Impact"
    ]

    def get_detected_techniques(self):
        """Get all techniques detected in this session."""
        conn = get_connection()

        # From simulations
        sim_rows = conn.execute("""
            SELECT mitre_id, COUNT(*) as count
            FROM simulations
            WHERE mitre_id != ''
            GROUP BY mitre_id
        """).fetchall()

        # From alerts
        alert_rows = conn.execute("""
            SELECT mitre_id, COUNT(*) as count
            FROM alerts
            WHERE mitre_id != ''
            GROUP BY mitre_id
        """).fetchall()

        conn.close()

        detected = {}
        for row in sim_rows:
            tid = row["mitre_id"]
            if tid:
                detected[tid] = detected.get(tid, 0) + row["count"]

        for row in alert_rows:
            tid = row["mitre_id"]
            if tid:
                detected[tid] = detected.get(tid, 0) + row["count"]

        return detected

    def generate_heatmap(self):
        """Generate MITRE ATT&CK heatmap data for dashboard."""
        detected   = self.get_detected_techniques()
        techniques = Config.MITRE_TECHNIQUES
        heatmap    = []

        for tid, info in techniques.items():
            count    = detected.get(tid, 0)
            if count > 5:    intensity = "high"
            elif count > 2:  intensity = "medium"
            elif count > 0:  intensity = "low"
            else:            intensity = "none"

            heatmap.append({
                "id":        tid,
                "name":      info["name"],
                "tactic":    info["tactic"],
                "count":     count,
                "intensity": intensity,
                "color":     self._get_color(intensity)
            })

        log(f"Heatmap generated: {len(detected)} techniques detected",
            "SUCCESS", "MITREMapper")
        return heatmap

    def _get_color(self, intensity):
        colors = {
            "high":   "#f85149",
            "medium": "#e3b341",
            "low":    "#388bce",
            "none":   "#21262d"
        }
        return colors.get(intensity, "#21262d")

    def get_coverage_report(self):
        """Generate ATT&CK coverage report."""
        heatmap  = self.generate_heatmap()
        total    = len(heatmap)
        detected = sum(1 for t in heatmap if t["intensity"] != "none")
        high     = sum(1 for t in heatmap if t["intensity"] == "high")
        medium   = sum(1 for t in heatmap if t["intensity"] == "medium")
        low      = sum(1 for t in heatmap if t["intensity"] == "low")

        return {
            "total_techniques":    total,
            "detected_techniques": detected,
            "coverage_pct":        round((detected / total) * 100, 1),
            "high_frequency":      high,
            "medium_frequency":    medium,
            "low_frequency":       low,
            "heatmap":             heatmap
        }

    def get_tactic_summary(self):
        """Summarize detections by tactic."""
        heatmap = self.generate_heatmap()
        summary = {}
        for t in heatmap:
            tactic = t["tactic"]
            if tactic not in summary:
                summary[tactic] = {"total": 0, "detected": 0}
            summary[tactic]["total"] += 1
            if t["intensity"] != "none":
                summary[tactic]["detected"] += 1
        return summary
