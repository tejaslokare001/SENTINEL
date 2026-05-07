"""
SENTINEL — ML Anomaly Detector
Uses Isolation Forest to detect anomalous security events
"""

import os
import sys
import numpy as np
import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.logger   import log
from core.database import get_connection, insert_alert
from core.config   import Config

try:
    from sklearn.ensemble import IsolationForest
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    log("scikit-learn not found — install with pip3", "WARN", "AnomalyDetector")

class AnomalyDetector:

    def __init__(self):
        self.model         = None
        self.is_trained    = False
        self.feature_names = [
            "failed_logins",
            "unique_ips",
            "root_attempts",
            "sudo_commands",
            "new_users",
            "invalid_users",
            "off_hours",        # 1 if between 23:00-06:00
            "event_count",
        ]

    # ══════════════════════════════════════════════════════
    #  FEATURE EXTRACTION
    # ══════════════════════════════════════════════════════

    def extract_features(self, events):
        """Convert raw log events into ML feature vectors."""
        if not events:
            return np.array([[0] * len(self.feature_names)])

        # Count event types
        failed_logins  = sum(1 for e in events if e["event_type"] == "FAILED_LOGIN")
        accepted       = sum(1 for e in events if e["event_type"] == "ACCEPTED_LOGIN")
        root_attempts  = sum(1 for e in events if "root" in e["raw_log"].lower()
                            and "FAILED" in e["event_type"])
        sudo_commands  = sum(1 for e in events if e["event_type"] == "SUDO_COMMAND")
        new_users      = sum(1 for e in events if e["event_type"] == "NEW_USER")
        invalid_users  = sum(1 for e in events if e["event_type"] == "INVALID_USER")

        # Unique source IPs
        ip_pattern = r"from ([\d.]+)"
        import re
        ips = set()
        for e in events:
            match = re.search(ip_pattern, e["raw_log"])
            if match:
                ips.add(match.group(1))

        # Off-hours check
        hour      = datetime.datetime.now().hour
        off_hours = 1 if (hour >= 23 or hour <= 6) else 0

        features = np.array([[
            failed_logins,
            len(ips),
            root_attempts,
            sudo_commands,
            new_users,
            invalid_users,
            off_hours,
            len(events)
        ]])

        return features

    # ══════════════════════════════════════════════════════
    #  TRAINING
    # ══════════════════════════════════════════════════════

    def train(self, normal_data=None):
        """Train Isolation Forest on normal behavior data."""
        if not ML_AVAILABLE:
            log("ML not available — skipping training", "WARN", "AnomalyDetector")
            return False

        log("Training Isolation Forest model...", "BLUE", "AnomalyDetector")

        # Generate synthetic normal baseline if no data provided
        if normal_data is None:
            np.random.seed(42)
            # Normal: low failed logins, 1-2 IPs, no root attempts
            normal_data = np.column_stack([
                np.random.poisson(0.5, 200),   # failed_logins
                np.random.randint(1, 3, 200),   # unique_ips
                np.zeros(200),                  # root_attempts
                np.random.poisson(0.2, 200),    # sudo_commands
                np.zeros(200),                  # new_users
                np.zeros(200),                  # invalid_users
                np.zeros(200),                  # off_hours
                np.random.randint(1, 10, 200),  # event_count
            ])

        self.model      = IsolationForest(
            contamination=0.1,  # 10% expected anomalies
            random_state=42,
            n_estimators=100
        )
        self.model.fit(normal_data)
        self.is_trained = True
        log("Model trained successfully on baseline data", "SUCCESS", "AnomalyDetector")
        return True

    # ══════════════════════════════════════════════════════
    #  DETECTION
    # ══════════════════════════════════════════════════════

    def detect(self, events):
        """Detect anomalies in a set of log events."""
        if not ML_AVAILABLE:
            return self._rule_based_detection(events)

        if not self.is_trained:
            self.train()

        features = self.extract_features(events)

        # Get anomaly score (-1=anomaly, 1=normal)
        prediction = self.model.predict(features)[0]
        score      = self.model.decision_function(features)[0]

        # Normalize score to 0-1 (higher = more anomalous)
        anomaly_score = max(0, min(1, (0.5 - score)))

        is_anomaly = prediction == -1

        result = {
            "is_anomaly":    is_anomaly,
            "anomaly_score": round(anomaly_score, 3),
            "features":      dict(zip(self.feature_names, features[0])),
            "event_count":   len(events),
        }

        if is_anomaly:
            self._generate_anomaly_alerts(result, events)
            log(f"ANOMALY DETECTED! Score: {anomaly_score:.3f}", "ALERT", "AnomalyDetector")
        else:
            log(f"No anomaly detected. Score: {anomaly_score:.3f}", "SUCCESS", "AnomalyDetector")

        self._update_db_scores(events, anomaly_score, is_anomaly)
        return result

    def _rule_based_detection(self, events):
        """Fallback rule-based detection without ML."""
        log("Using rule-based detection (no ML)", "WARN", "AnomalyDetector")
        failed   = sum(1 for e in events if e["event_type"] == "FAILED_LOGIN")
        new_user = sum(1 for e in events if e["event_type"] == "NEW_USER")
        root     = sum(1 for e in events if "root" in e["raw_log"].lower())

        is_anomaly    = failed >= 5 or new_user >= 1 or root >= 3
        anomaly_score = min(1.0, (failed * 0.1 + new_user * 0.4 + root * 0.15))

        result = {
            "is_anomaly":    is_anomaly,
            "anomaly_score": round(anomaly_score, 3),
            "event_count":   len(events),
            "method":        "rule_based"
        }

        if is_anomaly:
            self._generate_anomaly_alerts(result, events)
        return result

    def _generate_anomaly_alerts(self, result, events):
        """Generate alerts for detected anomalies."""
        features = result.get("features", {})

        # Brute force detection
        if features.get("failed_logins", 0) >= 5:
            insert_alert(
                "HIGH", "Anomaly Detection",
                "Brute Force Attack Detected",
                f"ML detected {features['failed_logins']:.0f} failed logins "
                f"(score: {result['anomaly_score']}). Possible brute force attack.",
                "AnomalyDetector", "", "T1110"
            )

        # New user creation
        if features.get("new_users", 0) >= 1:
            insert_alert(
                "HIGH", "Anomaly Detection",
                "Suspicious New User Account Created",
                f"ML detected new user creation during analysis window. "
                f"Possible backdoor account.",
                "AnomalyDetector", "", "T1136"
            )

        # Off-hours activity
        if features.get("off_hours", 0) == 1:
            insert_alert(
                "MEDIUM", "Anomaly Detection",
                "Off-Hours Login Activity Detected",
                f"ML detected login activity between 23:00-06:00. "
                f"Anomaly score: {result['anomaly_score']}",
                "AnomalyDetector", "", "T1078"
            )

        # General anomaly
        if result["anomaly_score"] > Config.ANOMALY_THRESHOLD:
            insert_alert(
                "MEDIUM", "Anomaly Detection",
                f"ML Anomaly Detected (Score: {result['anomaly_score']})",
                f"Isolation Forest flagged unusual activity pattern. "
                f"Events analyzed: {result['event_count']}",
                "AnomalyDetector", "", ""
            )

    def _update_db_scores(self, events, score, is_anomaly):
        """Update anomaly scores in database."""
        try:
            conn = get_connection()
            conn.execute("""
                UPDATE log_events
                SET anomaly_score=?, is_anomaly=?
                WHERE id IN (
                    SELECT id FROM log_events
                    ORDER BY id DESC LIMIT ?
                )
            """, (score, 1 if is_anomaly else 0, len(events)))
            conn.commit()
            conn.close()
        except Exception as e:
            log(f"DB update error: {e}", "ERROR", "AnomalyDetector")
