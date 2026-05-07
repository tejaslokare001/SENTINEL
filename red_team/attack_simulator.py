"""
SENTINEL — Red Team Attack Simulator
Simulates MITRE ATT&CK techniques in authorized lab environments
FOR EDUCATIONAL USE ONLY
"""

import os
import sys
import subprocess
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.config   import Config
from core.logger   import log
from core.database import insert_simulation, insert_alert

class AttackSimulator:

    def __init__(self):
        self.results  = []
        self.mitre    = Config.MITRE_TECHNIQUES

    # ══════════════════════════════════════════════════════
    #  DISCOVERY TECHNIQUES
    # ══════════════════════════════════════════════════════

    def t1082_system_discovery(self):
        """T1082 — System Information Discovery"""
        log("Simulating T1082 - System Discovery", "RED", "AttackSim")
        try:
            cmds = [
                ("hostname",        "Hostname enumeration"),
                ("uname -a",        "Kernel version"),
                ("whoami",          "Current user"),
                ("id",              "User privileges"),
                ("cat /etc/os-release | head -5", "OS details"),
            ]
            output = ""
            for cmd, desc in cmds:
                r = subprocess.run(cmd, shell=True,
                    capture_output=True, text=True, timeout=5)
                output += f"\n  [{desc}]\n  {r.stdout.strip()}\n"

            insert_simulation(
                "System Information Discovery",
                "T1082", "SUCCESS", output, "localhost"
            )
            insert_alert(
                "LOW", "Discovery",
                "T1082 — System Discovery Simulated",
                f"Attack simulator executed system enumeration commands.\n{output}",
                "AttackSimulator", "", "T1082"
            )
            return {"status": "SUCCESS", "technique": "T1082", "output": output}
        except Exception as e:
            return {"status": "ERROR", "technique": "T1082", "output": str(e)}

    def t1049_network_discovery(self):
        """T1049 — System Network Connections Discovery"""
        log("Simulating T1049 - Network Discovery", "RED", "AttackSim")
        try:
            cmds = [
                ("ip a",            "Network interfaces"),
                ("ss -tlnp",        "Listening ports"),
                ("ip route",        "Routing table"),
                ("cat /etc/hosts",  "Hosts file"),
            ]
            output = ""
            for cmd, desc in cmds:
                r = subprocess.run(cmd, shell=True,
                    capture_output=True, text=True, timeout=5)
                output += f"\n  [{desc}]\n  {r.stdout.strip()[:200]}\n"

            insert_simulation(
                "Network Connections Discovery",
                "T1049", "SUCCESS", output, "localhost"
            )
            insert_alert(
                "LOW", "Discovery",
                "T1049 — Network Discovery Simulated",
                output, "AttackSimulator", "", "T1049"
            )
            return {"status": "SUCCESS", "technique": "T1049", "output": output}
        except Exception as e:
            return {"status": "ERROR", "technique": "T1049", "output": str(e)}

    def t1057_process_discovery(self):
        """T1057 — Process Discovery"""
        log("Simulating T1057 - Process Discovery", "RED", "AttackSim")
        try:
            r = subprocess.run(
                "ps aux --no-headers | awk '{print $1,$2,$11}' | head -20",
                shell=True, capture_output=True, text=True, timeout=5
            )
            output = r.stdout

            insert_simulation(
                "Process Discovery", "T1057",
                "SUCCESS", output, "localhost"
            )
            insert_alert(
                "LOW", "Discovery",
                "T1057 — Process Discovery Simulated",
                output, "AttackSimulator", "", "T1057"
            )
            return {"status": "SUCCESS", "technique": "T1057", "output": output}
        except Exception as e:
            return {"status": "ERROR", "technique": "T1057", "output": str(e)}

    # ══════════════════════════════════════════════════════
    #  CREDENTIAL ACCESS TECHNIQUES
    # ══════════════════════════════════════════════════════

    def t1110_brute_force_simulation(self):
        """T1110 — Brute Force (Simulated — no actual attack)"""
        log("Simulating T1110 - Brute Force Detection", "RED", "AttackSim")
        try:
            # Simulate failed login attempts in logs (safe — no real attack)
            output = ""
            fake_attempts = [
                ("192.168.56.200", "admin"),
                ("192.168.56.200", "root"),
                ("192.168.56.200", "user"),
                ("192.168.56.200", "administrator"),
                ("192.168.56.200", "test"),
            ]
            for ip, user in fake_attempts:
                output += f"  FAILED LOGIN: user={user} from={ip} (simulated)\n"

            insert_simulation(
                "Brute Force Simulation", "T1110",
                "SIMULATED", output, "localhost"
            )
            insert_alert(
                "HIGH", "Credential Access",
                "T1110 — Brute Force Attack Simulated",
                f"5 simulated failed login attempts detected:\n{output}",
                "AttackSimulator", "192.168.56.200", "T1110"
            )
            return {"status": "SIMULATED", "technique": "T1110", "output": output}
        except Exception as e:
            return {"status": "ERROR", "technique": "T1110", "output": str(e)}

    # ══════════════════════════════════════════════════════
    #  PERSISTENCE TECHNIQUES
    # ══════════════════════════════════════════════════════

    def t1053_persistence_check(self):
        """T1053 — Scheduled Task/Job (check existing crontabs)"""
        log("Simulating T1053 - Persistence Check", "RED", "AttackSim")
        try:
            r = subprocess.run(
                "crontab -l 2>/dev/null",
                shell=True, capture_output=True, text=True
            )
            output = r.stdout or "No crontab entries found"

            insert_simulation(
                "Scheduled Task Discovery", "T1053",
                "SUCCESS", output, "localhost"
            )
            insert_alert(
                "MEDIUM", "Persistence",
                "T1053 — Scheduled Task Check Simulated",
                f"Crontab enumeration result:\n{output}",
                "AttackSimulator", "", "T1053"
            )
            return {"status": "SUCCESS", "technique": "T1053", "output": output}
        except Exception as e:
            return {"status": "ERROR", "technique": "T1053", "output": str(e)}

    # ══════════════════════════════════════════════════════
    #  LATERAL MOVEMENT
    # ══════════════════════════════════════════════════════

    def t1046_network_scan(self):
        """T1046 — Network Service Scanning"""
        log("Simulating T1046 - Network Scan", "RED", "AttackSim")
        try:
            # Scan only localhost — safe for lab
            r = subprocess.run(
                "nmap -sV --open -p 22,80,443,8080,3306,5432 127.0.0.1 2>/dev/null",
                shell=True, capture_output=True, text=True, timeout=30
            )
            output = r.stdout or "Nmap not found — install with: apt install nmap"

            insert_simulation(
                "Network Service Scan", "T1046",
                "SUCCESS", output, "127.0.0.1"
            )
            insert_alert(
                "MEDIUM", "Discovery",
                "T1046 — Network Scan Simulated",
                f"Port scan on localhost:\n{output}",
                "AttackSimulator", "127.0.0.1", "T1046"
            )
            return {"status": "SUCCESS", "technique": "T1046", "output": output}
        except Exception as e:
            return {"status": "ERROR", "technique": "T1046", "output": str(e)}

    # ══════════════════════════════════════════════════════
    #  FULL KILL CHAIN SIMULATION
    # ══════════════════════════════════════════════════════

    def run_full_simulation(self):
        """Run complete MITRE ATT&CK kill chain simulation."""
        log("="*55, "RED", "AttackSim")
        log("STARTING FULL KILL CHAIN SIMULATION", "RED", "AttackSim")
        log("="*55, "RED", "AttackSim")

        phases = [
            ("Reconnaissance",    self.t1046_network_scan),
            ("Discovery",         self.t1082_system_discovery),
            ("Discovery",         self.t1049_network_discovery),
            ("Discovery",         self.t1057_process_discovery),
            ("Credential Access", self.t1110_brute_force_simulation),
            ("Persistence",       self.t1053_persistence_check),
        ]

        results  = []
        success  = 0
        failed   = 0

        for phase, func in phases:
            log(f"Phase: {phase} → {func.__name__}", "RED", "AttackSim")
            result = func()
            results.append(result)
            if result["status"] in ["SUCCESS", "SIMULATED"]:
                success += 1
                log(f"✅ {result['technique']} completed", "SUCCESS", "AttackSim")
            else:
                failed += 1
                log(f"❌ {result['technique']} failed", "ERROR", "AttackSim")

        summary = {
            "total":    len(phases),
            "success":  success,
            "failed":   failed,
            "results":  results,
            "timestamp":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

        log(f"Simulation complete: {success}/{len(phases)} techniques succeeded",
            "SUCCESS", "AttackSim")
        return summary

    def run_technique(self, technique_id):
        """Run a single technique by MITRE ID."""
        mapping = {
            "T1082": self.t1082_system_discovery,
            "T1049": self.t1049_network_discovery,
            "T1057": self.t1057_process_discovery,
            "T1110": self.t1110_brute_force_simulation,
            "T1053": self.t1053_persistence_check,
            "T1046": self.t1046_network_scan,
        }
        func = mapping.get(technique_id.upper())
        if func:
            return func()
        return {"status": "ERROR", "output": f"Unknown technique: {technique_id}"}
