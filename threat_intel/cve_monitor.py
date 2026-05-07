"""
SENTINEL — CVE Monitor
Monitors NVD feed for critical vulnerabilities
"""

import os
import sys
import requests
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import get_connection, insert_alert

class CVEMonitor:

    NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # ══════════════════════════════════════════════════════
    #  FETCH CVEs
    # ══════════════════════════════════════════════════════

    def fetch_recent_cves(self, days_back=7, limit=10):
        """Fetch recent CVEs from NVD API."""
        log(f"Fetching CVEs from last {days_back} days...", "BLUE", "CVEMonitor")
        try:
            end_date   = datetime.datetime.now()
            start_date = end_date - datetime.timedelta(days=days_back)

            params = {
                "pubStartDate": start_date.strftime("%Y-%m-%dT00:00:00.000"),
                "pubEndDate":   end_date.strftime("%Y-%m-%dT23:59:59.000"),
                "resultsPerPage": limit,
                "cvssV3Severity": "CRITICAL"
            }

            r = requests.get(self.NVD_API, params=params, timeout=15)

            if r.status_code == 200:
                data         = r.json()
                vulnerabilities = data.get("vulnerabilities", [])
                cves         = []

                for vuln in vulnerabilities:
                    cve   = vuln.get("cve", {})
                    cve_id= cve.get("id", "")
                    desc  = cve.get("descriptions", [{}])[0].get("value", "")
                    metrics = cve.get("metrics", {})

                    # Get CVSS score
                    cvss_score = 0.0
                    severity   = "UNKNOWN"
                    cvss_data  = (
                        metrics.get("cvssMetricV31", [{}]) or
                        metrics.get("cvssMetricV30", [{}]) or
                        metrics.get("cvssMetricV2",  [{}])
                    )
                    if cvss_data:
                        cvss_score = cvss_data[0].get(
                            "cvssData", {}
                        ).get("baseScore", 0.0)
                        severity   = cvss_data[0].get(
                            "cvssData", {}
                        ).get("baseSeverity", "UNKNOWN")

                    cve_entry = {
                        "cve_id":      cve_id,
                        "description": desc[:300],
                        "cvss_score":  cvss_score,
                        "severity":    severity,
                        "published":   cve.get("published", "")[:10]
                    }
                    cves.append(cve_entry)
                    self._store_cve(cve_entry)

                log(f"Fetched {len(cves)} critical CVEs", "SUCCESS", "CVEMonitor")

                # Alert on critical CVEs
                critical = [c for c in cves if c["cvss_score"] >= 9.0]
                if critical:
                    insert_alert(
                        "HIGH", "Vulnerability Intelligence",
                        f"{len(critical)} Critical CVEs (CVSS ≥9.0) Detected",
                        "\n".join([
                            f"{c['cve_id']} (CVSS:{c['cvss_score']}) — "
                            f"{c['description'][:100]}"
                            for c in critical
                        ]),
                        "CVEMonitor", "", ""
                    )

                return cves

            else:
                log(f"NVD API error: {r.status_code}", "ERROR", "CVEMonitor")
                return self._get_demo_cves()

        except Exception as e:
            log(f"CVE fetch error: {e} — using demo data", "WARN", "CVEMonitor")
            return self._get_demo_cves()

    def _store_cve(self, cve):
        """Store CVE in database."""
        try:
            conn = get_connection()
            conn.execute("""
                INSERT OR IGNORE INTO cves
                (cve_id, description, cvss_score, severity, published, last_seen)
                VALUES (?,?,?,?,?,?)
            """, (
                cve["cve_id"], cve["description"],
                cve["cvss_score"], cve["severity"],
                cve["published"],
                datetime.datetime.now().strftime("%Y-%m-%d")
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            log(f"CVE store error: {e}", "ERROR", "CVEMonitor")

    def _get_demo_cves(self):
        """Return demo CVEs when API unavailable."""
        log("Using demo CVE data", "INFO", "CVEMonitor")
        return [
            {
                "cve_id":      "CVE-2024-0001",
                "description": "Critical RCE vulnerability in widely used web framework",
                "cvss_score":  9.8,
                "severity":    "CRITICAL",
                "published":   datetime.datetime.now().strftime("%Y-%m-%d")
            },
            {
                "cve_id":      "CVE-2024-0002",
                "description": "Authentication bypass in enterprise VPN solution",
                "cvss_score":  9.1,
                "severity":    "CRITICAL",
                "published":   datetime.datetime.now().strftime("%Y-%m-%d")
            },
            {
                "cve_id":      "CVE-2024-0003",
                "description": "SQL injection in popular CMS allowing data exfiltration",
                "cvss_score":  8.8,
                "severity":    "HIGH",
                "published":   datetime.datetime.now().strftime("%Y-%m-%d")
            },
        ]

    def get_stored_cves(self, limit=20):
        """Get CVEs from database."""
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM cves
            ORDER BY cvss_score DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def search_cve(self, keyword):
        """Search CVEs by keyword."""
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM cves
            WHERE description LIKE ? OR cve_id LIKE ?
            ORDER BY cvss_score DESC LIMIT 10
        """, (f"%{keyword}%", f"%{keyword}%")).fetchall()
        conn.close()
        return [dict(r) for r in rows]
