"""
SENTINEL — Database Module
Unified SQLite data store for all platform components
"""

import sqlite3
import os
import datetime
from core.config import Config

def get_connection():
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_database():
    """Create all tables on first run."""
    conn = get_connection()
    c    = conn.cursor()

    # ── Alerts Table ──────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            severity    TEXT,
            category    TEXT,
            title       TEXT,
            description TEXT,
            source      TEXT,
            ioc         TEXT,
            mitre_id    TEXT,
            status      TEXT DEFAULT 'open'
        )
    """)

    # ── IOC Table ─────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS iocs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            ioc         TEXT,
            ioc_type    TEXT,
            threat_score INTEGER,
            verdict     TEXT,
            vt_malicious INTEGER,
            abuse_score  INTEGER,
            otx_pulses   INTEGER,
            tags        TEXT
        )
    """)

    # ── Attack Simulations Table ──────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS simulations (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            technique   TEXT,
            mitre_id    TEXT,
            status      TEXT,
            result      TEXT,
            target      TEXT
        )
    """)

    # ── Log Events Table ──────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS log_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            source      TEXT,
            event_type  TEXT,
            raw_log     TEXT,
            anomaly_score REAL DEFAULT 0.0,
            is_anomaly  INTEGER DEFAULT 0
        )
    """)

    # ── CVE Table ─────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS cves (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id      TEXT UNIQUE,
            description TEXT,
            cvss_score  REAL,
            severity    TEXT,
            published   TEXT,
            last_seen   TEXT
        )
    """)

    conn.commit()
    conn.close()
    print("[+] SENTINEL database initialized")

def insert_alert(severity, category, title,
                 description, source="", ioc="", mitre_id=""):
    conn = get_connection()
    conn.execute("""
        INSERT INTO alerts
        (timestamp, severity, category, title,
         description, source, ioc, mitre_id)
        VALUES (?,?,?,?,?,?,?,?)
    """, (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        severity, category, title, description,
        source, ioc, mitre_id
    ))
    conn.commit()
    conn.close()

def insert_ioc(ioc, ioc_type, threat_score, verdict,
               vt_malicious=0, abuse_score=0, otx_pulses=0, tags=""):
    conn = get_connection()
    conn.execute("""
        INSERT INTO iocs
        (timestamp, ioc, ioc_type, threat_score, verdict,
         vt_malicious, abuse_score, otx_pulses, tags)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ioc, ioc_type, threat_score, verdict,
        vt_malicious, abuse_score, otx_pulses, tags
    ))
    conn.commit()
    conn.close()

def insert_simulation(technique, mitre_id, status, result, target="lab"):
    conn = get_connection()
    conn.execute("""
        INSERT INTO simulations
        (timestamp, technique, mitre_id, status, result, target)
        VALUES (?,?,?,?,?,?)
    """, (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        technique, mitre_id, status, result, target
    ))
    conn.commit()
    conn.close()

def get_alerts(limit=50):
    conn = get_connection()
    rows = conn.execute("""
        SELECT * FROM alerts
        ORDER BY timestamp DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_stats():
    conn = get_connection()
    stats = {
        "total_alerts":    conn.execute(
            "SELECT COUNT(*) FROM alerts").fetchone()[0],
        "open_alerts":     conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0],
        "high_alerts":     conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity='HIGH'").fetchone()[0],
        "total_iocs":      conn.execute(
            "SELECT COUNT(*) FROM iocs").fetchone()[0],
        "malicious_iocs":  conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE verdict='HIGH THREAT'").fetchone()[0],
        "simulations":     conn.execute(
            "SELECT COUNT(*) FROM simulations").fetchone()[0],
        "log_events":      conn.execute(
            "SELECT COUNT(*) FROM log_events").fetchone()[0],
        "anomalies":       conn.execute(
            "SELECT COUNT(*) FROM log_events WHERE is_anomaly=1").fetchone()[0],
    }
    conn.close()
    return stats
