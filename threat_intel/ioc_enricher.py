"""
SENTINEL — IOC Enricher
Multi-source threat intelligence lookup
VirusTotal + AbuseIPDB + AlienVault OTX
"""

import os
import re
import sys
import requests
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.config   import Config
from core.logger   import log
from core.database import insert_ioc, insert_alert, get_connection

class IOCEnricher:

    def __init__(self):
        self.vt_key    = Config.VT_API_KEY
        self.abuse_key = Config.ABUSE_API_KEY
        self.otx_key   = Config.OTX_API_KEY

    # ══════════════════════════════════════════════════════
    #  IOC TYPE DETECTION
    # ══════════════════════════════════════════════════════

    def detect_type(self, ioc):
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
            return "IPv4"
        if re.match(r"^[a-fA-F0-9]{32}$", ioc):
            return "MD5"
        if re.match(r"^[a-fA-F0-9]{64}$", ioc):
            return "SHA256"
        return "Domain"

    # ══════════════════════════════════════════════════════
    #  VIRUSTOTAL
    # ══════════════════════════════════════════════════════

    def check_virustotal(self, ioc):
        if not self.vt_key:
            log("VT API key missing — skipping", "WARN", "IOCEnricher")
            return {"error": "No API key"}
        try:
            headers = {"x-apikey": self.vt_key}
            ioc_type = self.detect_type(ioc)

            if ioc_type == "IPv4":
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
            elif ioc_type in ["MD5","SHA256"]:
                url = f"https://www.virustotal.com/api/v3/files/{ioc}"
            else:
                url = f"https://www.virustotal.com/api/v3/domains/{ioc}"

            r = requests.get(url, headers=headers, timeout=10)
            if r.status_code == 200:
                stats = r.json()["data"]["attributes"]["last_analysis_stats"]
                return {
                    "malicious":  stats.get("malicious",  0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless":   stats.get("harmless",   0),
                    "total":      sum(stats.values())
                }
            return {"error": f"HTTP {r.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    # ══════════════════════════════════════════════════════
    #  ABUSEIPDB
    # ══════════════════════════════════════════════════════

    def check_abuseipdb(self, ioc):
        if self.detect_type(ioc) != "IPv4":
            return {"skipped": True}
        if not self.abuse_key:
            return {"error": "No API key"}
        try:
            headers = {"Key": self.abuse_key, "Accept": "application/json"}
            params  = {"ipAddress": ioc, "maxAgeInDays": 90}
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers=headers, params=params, timeout=10
            )
            if r.status_code == 200:
                d = r.json()["data"]
                return {
                    "score":   d["abuseConfidenceScore"],
                    "country": d.get("countryCode", "Unknown"),
                    "isp":     d.get("isp", "Unknown"),
                    "reports": d["totalReports"]
                }
            return {"error": f"HTTP {r.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    # ══════════════════════════════════════════════════════
    #  ALIENVAULT OTX
    # ══════════════════════════════════════════════════════

    def check_otx(self, ioc):
        if not self.otx_key:
            return {"error": "No API key"}
        try:
            headers  = {"X-OTX-API-KEY": self.otx_key}
            ioc_type = self.detect_type(ioc)

            if ioc_type == "IPv4":
                url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ioc}/general"
            elif ioc_type in ["MD5","SHA256"]:
                url = f"https://otx.alienvault.com/api/v1/indicators/file/{ioc}/general"
            else:
                url = f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc}/general"

            r = requests.get(url, headers=headers, timeout=10)
            if r.status_code == 200:
                data   = r.json()
                pulses = data.get("pulse_info", {}).get("pulses", [])
                count  = data.get("pulse_info", {}).get("count", 0)
                tags   = [p.get("name","") for p in pulses[:5]]
                return {"pulse_count": count, "tags": tags}
            return {"error": f"HTTP {r.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    # ══════════════════════════════════════════════════════
    #  THREAT SCORE
    # ══════════════════════════════════════════════════════

    def calculate_score(self, vt, abuse, otx):
        score = 0
        if vt.get("malicious",    0) > 5:  score += 40
        elif vt.get("malicious",  0) > 0:  score += 20
        if abuse.get("score",     0) >= 80: score += 40
        elif abuse.get("score",   0) >= 40: score += 20
        if otx.get("pulse_count", 0) > 5:  score += 20
        elif otx.get("pulse_count",0) > 0: score += 10
        return min(100, score)

    def get_verdict(self, score):
        if score >= 70: return "HIGH THREAT"
        if score >= 40: return "MEDIUM THREAT"
        return "CLEAN"

    # ══════════════════════════════════════════════════════
    #  FULL ENRICHMENT
    # ══════════════════════════════════════════════════════

    def enrich(self, ioc):
        """Full multi-source enrichment of an IOC."""
        log(f"Enriching IOC: {ioc}", "BLUE", "IOCEnricher")

        ioc_type = self.detect_type(ioc)
        vt       = self.check_virustotal(ioc)
        abuse    = self.check_abuseipdb(ioc)
        otx      = self.check_otx(ioc)
        score    = self.calculate_score(vt, abuse, otx)
        verdict  = self.get_verdict(score)

        tags = ",".join(otx.get("tags", [])) if isinstance(otx, dict) else ""

        # Store in database
        insert_ioc(
            ioc, ioc_type, score, verdict,
            vt.get("malicious", 0),
            abuse.get("score",  0),
            otx.get("pulse_count", 0),
            tags
        )

        # Generate alert if threatening
        if score >= Config.HIGH_RISK_IOC_SCORE:
            insert_alert(
                "HIGH", "Threat Intelligence",
                f"High-Risk IOC Detected: {ioc}",
                f"Threat score: {score}/100\nVerdict: {verdict}\n"
                f"VT Malicious: {vt.get('malicious',0)}\n"
                f"Abuse Score: {abuse.get('score',0)}%\n"
                f"OTX Pulses: {otx.get('pulse_count',0)}",
                "IOCEnricher", ioc, ""
            )
        elif score >= Config.MEDIUM_RISK_IOC_SCORE:
            insert_alert(
                "MEDIUM", "Threat Intelligence",
                f"Medium-Risk IOC: {ioc}",
                f"Threat score: {score}/100",
                "IOCEnricher", ioc, ""
            )

        result = {
            "ioc":        ioc,
            "type":       ioc_type,
            "score":      score,
            "verdict":    verdict,
            "virustotal": vt,
            "abuseipdb":  abuse,
            "otx":        otx,
            "timestamp":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

        log(f"IOC {ioc} → {verdict} (score: {score})", "SUCCESS", "IOCEnricher")
        return result

    def bulk_enrich(self, iocs):
        """Enrich multiple IOCs at once."""
        results = []
        for ioc in iocs:
            result = self.enrich(ioc.strip())
            results.append(result)
        return results

    def get_recent_iocs(self, limit=20):
        """Get recently enriched IOCs from database."""
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM iocs
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
