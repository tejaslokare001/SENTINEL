"""
SENTINEL — Alert Engine
Correlates, deduplicates and scores security alerts
"""

import os
import sys
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import get_connection, insert_alert, get_alerts
from core.config   import Config

class AlertEngine:

    SEVERITY_SCORES = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

    # ══════════════════════════════════════════════════════
    #  CORRELATION
    # ══════════════════════════════════════════════════════

    def correlate_alerts(self):
        """Correlate related alerts into incidents."""
        log("Running alert correlation...", "BLUE", "AlertEngine")
        alerts     = get_alerts(100)
        incidents  = []

        # Group by IOC
        ioc_groups = {}
        for alert in alerts:
            ioc = alert.get("ioc", "")
            if ioc:
                if ioc not in ioc_groups:
                    ioc_groups[ioc] = []
                ioc_groups[ioc].append(alert)

        # Create incidents for IOCs with multiple alerts
        for ioc, related in ioc_groups.items():
            if len(related) >= 2:
                techniques = list(set([
                    a.get("mitre_id","") for a in related
                    if a.get("mitre_id")
                ]))
                incidents.append({
                    "ioc":        ioc,
                    "alert_count":len(related),
                    "techniques": techniques,
                    "severity":   self._calculate_severity(related),
                    "first_seen": related[-1]["timestamp"],
                    "last_seen":  related[0]["timestamp"],
                })
                log(f"Incident correlated for IOC {ioc}: "
                    f"{len(related)} alerts", "ALERT", "AlertEngine")

        # Detect brute force pattern
        brute_force = self._detect_brute_force_pattern(alerts)
        if brute_force:
            incidents.append(brute_force)

        return incidents

    def _detect_brute_force_pattern(self, alerts):
        """Detect brute force pattern from multiple failed logins."""
        brute_alerts = [
            a for a in alerts
            if "brute" in a.get("title","").lower()
            or "failed" in a.get("title","").lower()
        ]
        if len(brute_alerts) >= 3:
            insert_alert(
                "CRITICAL", "Incident",
                "Brute Force Incident — Multiple Alerts Correlated",
                f"Correlated {len(brute_alerts)} brute force alerts. "
                f"Recommend immediate investigation.",
                "AlertEngine", "", "T1110"
            )
            return {
                "type":       "Brute Force Incident",
                "alert_count":len(brute_alerts),
                "severity":   "CRITICAL",
                "mitre_id":   "T1110",
            }
        return None

    def _calculate_severity(self, alerts):
        """Calculate combined severity from related alerts."""
        scores = [
            self.SEVERITY_SCORES.get(a.get("severity","LOW"), 1)
            for a in alerts
        ]
        avg = sum(scores) / len(scores)
        if avg >= 2.5: return "HIGH"
        if avg >= 1.5: return "MEDIUM"
        return "LOW"

    # ══════════════════════════════════════════════════════
    #  DEDUPLICATION
    # ══════════════════════════════════════════════════════

    def deduplicate_alerts(self):
        """Mark duplicate alerts within 10 minute window."""
        conn      = get_connection()
        alerts    = conn.execute("""
            SELECT * FROM alerts
            ORDER BY timestamp DESC LIMIT 200
        """).fetchall()

        seen    = {}
        dupes   = 0
        for alert in alerts:
            key = f"{alert['title']}_{alert['source']}"
            if key in seen:
                conn.execute("""
                    UPDATE alerts SET status='duplicate'
                    WHERE id=?
                """, (alert['id'],))
                dupes += 1
            else:
                seen[key] = alert['id']

        conn.commit()
        conn.close()
        log(f"Deduplicated {dupes} duplicate alerts", "INFO", "AlertEngine")
        return dupes

    # ══════════════════════════════════════════════════════
    #  RISK SCORING
    # ══════════════════════════════════════════════════════

    def calculate_risk_score(self):
        """Calculate overall environment risk score 0-100."""
        conn   = get_connection()
        high   = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity='HIGH'"
        ).fetchone()[0]
        medium = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity='MEDIUM'"
        ).fetchone()[0]
        low    = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity='LOW'"
        ).fetchone()[0]
        anomalies = conn.execute(
            "SELECT COUNT(*) FROM log_events WHERE is_anomaly=1"
        ).fetchone()[0]
        conn.close()

        score = min(100, (high * 15) + (medium * 7) + (low * 2) + (anomalies * 5))

        if score >= 70:
            risk_level = "CRITICAL"
        elif score >= 50:
            risk_level = "HIGH"
        elif score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        log(f"Risk Score: {score}/100 ({risk_level})", "BLUE", "AlertEngine")
        return {"score": score, "level": risk_level,
                "high": high, "medium": medium,
                "low": low, "anomalies": anomalies}

    # ══════════════════════════════════════════════════════
    #  SUMMARY
    # ══════════════════════════════════════════════════════

    def get_summary(self):
        """Get full alert engine summary."""
        incidents  = self.correlate_alerts()
        dupes      = self.deduplicate_alerts()
        risk       = self.calculate_risk_score()
        alerts     = get_alerts(20)

        return {
            "risk":      risk,
            "incidents": incidents,
            "dupes":     dupes,
            "recent":    alerts
        }
