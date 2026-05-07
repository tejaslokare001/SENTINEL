"""
SENTINEL — C2 Bridge
Links SENTINEL platform to PyC2 framework
"""

import os
import sys
import requests
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import insert_alert

class C2Bridge:

    def __init__(self, c2_host="127.0.0.1", c2_port=8080):
        self.base_url = f"http://{c2_host}:{c2_port}"
        self.connected = False

    def check_connection(self):
        """Check if PyC2 server is reachable."""
        try:
            r = requests.get(f"{self.base_url}/sessions", timeout=3)
            if r.status_code == 200:
                self.connected = True
                log("PyC2 server connected", "SUCCESS", "C2Bridge")
                return True
        except:
            pass
        self.connected = False
        log("PyC2 server not reachable", "WARN", "C2Bridge")
        return False

    def get_sessions(self):
        """Get active sessions from PyC2."""
        try:
            r = requests.get(f"{self.base_url}/sessions", timeout=5)
            if r.status_code == 200:
                sessions = r.json()
                if sessions:
                    insert_alert(
                        "HIGH", "C2 Activity",
                        f"{len(sessions)} Active C2 Session(s) Detected",
                        f"PyC2 has {len(sessions)} active agent(s) connected.",
                        "C2Bridge"
                    )
                return sessions
        except Exception as e:
            log(f"Failed to get sessions: {e}", "ERROR", "C2Bridge")
        return []

    def send_command(self, agent_id, command):
        """Send command to agent via PyC2."""
        try:
            r = requests.post(
                f"{self.base_url}/send_command",
                json={"agent_id": agent_id, "command": command},
                timeout=5
            )
            if r.status_code == 200:
                data = r.json()
                log(f"Command sent to {agent_id}: {command}",
                    "SUCCESS", "C2Bridge")
                return data
        except Exception as e:
            log(f"Failed to send command: {e}", "ERROR", "C2Bridge")
        return {}

    def get_result(self, cmd_id):
        """Get command result from PyC2."""
        try:
            r = requests.get(
                f"{self.base_url}/get_result/{cmd_id}",
                timeout=5
            )
            if r.status_code == 200:
                return r.json()
        except Exception as e:
            log(f"Failed to get result: {e}", "ERROR", "C2Bridge")
        return {}

    def get_status(self):
        """Return C2 bridge status summary."""
        connected = self.check_connection()
        sessions  = self.get_sessions() if connected else []
        return {
            "connected":      connected,
            "c2_url":         self.base_url,
            "active_sessions":len(sessions),
            "sessions":       sessions
        }
