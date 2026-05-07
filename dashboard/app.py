"""
SENTINEL — Unified Dashboard Application
Full Spectrum Cyber Operations Platform
Author: Tejas Lokare
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from flask import Flask, render_template, request, jsonify, send_file
import datetime
import io

from core.config             import Config
from core.database           import (init_database, get_stats,
                                     get_alerts, get_connection)
from core.logger             import log
from red_team.attack_simulator  import AttackSimulator
from red_team.c2_bridge         import C2Bridge
from blue_team.log_ingestor     import LogIngestor
from blue_team.anomaly_detector import AnomalyDetector
from blue_team.alert_engine     import AlertEngine
from blue_team.ir_playbooks     import IRPlaybooks
from threat_intel.ioc_enricher  import IOCEnricher
from threat_intel.cve_monitor   import CVEMonitor
from threat_intel.mitre_mapper  import MITREMapper
from threat_intel.hunt_queries  import HuntQueries

# ── Initialize ────────────────────────────────────────────────────────
app        = Flask(__name__,
                   template_folder=os.path.join(
                       os.path.dirname(__file__), "templates"))
init_database()

# ── Component instances ───────────────────────────────────────────────
simulator  = AttackSimulator()
c2_bridge  = C2Bridge()
ingestor   = LogIngestor()
detector   = AnomalyDetector()
alert_eng  = AlertEngine()
ir         = IRPlaybooks()
enricher   = IOCEnricher()
cve_mon    = CVEMonitor()
mapper     = MITREMapper()
hunter     = HuntQueries()

detector.train()  # Train ML model on startup

# ════════════════════════════════════════════════════════════════════
#  PAGE ROUTES
# ════════════════════════════════════════════════════════════════════

@app.route("/")
@app.route("/dashboard")
def index():
    return render_template("index.html")

@app.route("/redteam")
def redteam():
    return render_template("red_team.html")

@app.route("/blueteam")
def blueteam():
    return render_template("blue_team.html")

@app.route("/threatintel")
def threatintel():
    return render_template("threat_intel.html")

@app.route("/reports")
def reports():
    return render_template("reports.html")

# ════════════════════════════════════════════════════════════════════
#  API — DASHBOARD
# ════════════════════════════════════════════════════════════════════

@app.route("/api/stats")
def api_stats():
    stats  = get_stats()
    risk   = alert_eng.calculate_risk_score()
    c2     = c2_bridge.get_status()
    return jsonify({**stats, "risk": risk, "c2": c2})

@app.route("/api/alerts")
def api_alerts():
    limit  = request.args.get("limit", 30, type=int)
    alerts = get_alerts(limit)
    return jsonify(alerts)

@app.route("/api/logs")
def api_logs():
    log_file = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "logs", "sentinel.log"
    )
    if not os.path.exists(log_file):
        return jsonify({"logs": "No logs yet"})
    with open(log_file) as f:
        lines = f.readlines()[-50:]
    return jsonify({"logs": "".join(lines)})

# ════════════════════════════════════════════════════════════════════
#  API — RED TEAM
# ════════════════════════════════════════════════════════════════════

@app.route("/api/red/simulate", methods=["POST"])
def api_simulate():
    data      = request.get_json()
    technique = data.get("technique", "all")
    if technique == "all":
        result = simulator.run_full_simulation()
    else:
        result = simulator.run_technique(technique)
    return jsonify(result)

@app.route("/api/red/c2_status")
def api_c2_status():
    return jsonify(c2_bridge.get_status())

@app.route("/api/red/simulations")
def api_simulations():
    conn = get_connection()
    rows = conn.execute("""
        SELECT * FROM simulations
        ORDER BY timestamp DESC LIMIT 20
    """).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

# ════════════════════════════════════════════════════════════════════
#  API — BLUE TEAM
# ════════════════════════════════════════════════════════════════════

@app.route("/api/blue/ingest", methods=["POST"])
def api_ingest():
    events = ingestor.ingest_all()
    result = detector.detect(events)
    return jsonify({
        "events_ingested": len(events),
        "anomaly":         result
    })

@app.route("/api/blue/anomaly_scan", methods=["POST"])
def api_anomaly_scan():
    conn   = get_connection()
    rows   = conn.execute("""
        SELECT * FROM log_events
        ORDER BY id DESC LIMIT 100
    """).fetchall()
    conn.close()
    events = [dict(r) for r in rows]
    if not events:
        events = ingestor._generate_demo_auth_events()
    result = detector.detect(events)
    return jsonify(result)

@app.route("/api/blue/ir_playbook", methods=["POST"])
def api_ir_playbook():
    data     = request.get_json()
    playbook = data.get("playbook", "brute_force")
    mapping  = {
        "brute_force":       ir.playbook_brute_force,
        "suspicious_user":   ir.playbook_suspicious_user,
        "malware_detection": ir.playbook_malware_detection,
    }
    func   = mapping.get(playbook, ir.playbook_brute_force)
    result = func()
    return jsonify(result)

@app.route("/api/blue/log_events")
def api_log_events():
    conn = get_connection()
    rows = conn.execute("""
        SELECT * FROM log_events
        ORDER BY id DESC LIMIT 30
    """).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

# ════════════════════════════════════════════════════════════════════
#  API — THREAT INTEL
# ════════════════════════════════════════════════════════════════════

@app.route("/api/intel/enrich", methods=["POST"])
def api_enrich():
    data   = request.get_json()
    ioc    = data.get("ioc", "").strip()
    if not ioc:
        return jsonify({"error": "No IOC provided"})
    result = enricher.enrich(ioc)
    return jsonify(result)

@app.route("/api/intel/cves")
def api_cves():
    cves = cve_mon.fetch_recent_cves(days_back=7, limit=10)
    return jsonify(cves)

@app.route("/api/intel/stored_cves")
def api_stored_cves():
    return jsonify(cve_mon.get_stored_cves())

@app.route("/api/intel/heatmap")
def api_heatmap():
    return jsonify(mapper.generate_heatmap())

@app.route("/api/intel/coverage")
def api_coverage():
    return jsonify(mapper.get_coverage_report())

@app.route("/api/intel/hunt", methods=["POST"])
def api_hunt():
    data     = request.get_json()
    query_id = data.get("query_id", "all")
    if query_id == "all":
        result = hunter.run_all_hunts()
    else:
        result = hunter.run_query(query_id)
    return jsonify(result)

@app.route("/api/intel/hunt_queries")
def api_hunt_queries():
    return jsonify(hunter.get_queries_list())

@app.route("/api/intel/recent_iocs")
def api_recent_iocs():
    return jsonify(enricher.get_recent_iocs())

# ════════════════════════════════════════════════════════════════════
#  API — REPORT GENERATOR
# ════════════════════════════════════════════════════════════════════

@app.route("/api/report/generate", methods=["POST"])
def api_generate_report():
    from reportlab.lib.pagesizes import A4
    from reportlab.lib            import colors
    from reportlab.lib.styles     import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus       import (SimpleDocTemplate, Paragraph,
                                          Spacer, Table, TableStyle,
                                          HRFlowable)
    from reportlab.lib.units      import cm

    data     = request.get_json()
    operator = data.get("operator", "Tejas Lokare")
    scope    = data.get("scope",    "Authorized Lab Environment")
    now      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    stats    = get_stats()
    risk     = alert_eng.calculate_risk_score()
    alerts   = get_alerts(20)
    coverage = mapper.get_coverage_report()
    heatmap  = coverage["heatmap"]

    buffer   = io.BytesIO()
    doc      = SimpleDocTemplate(buffer, pagesize=A4,
                                 leftMargin=2*cm,  rightMargin=2*cm,
                                 topMargin=2*cm,   bottomMargin=2*cm)
    story    = []

    # ── Colors ──────────────────────────────────────────────────
    RED      = colors.HexColor("#f85149")
    BLUE     = colors.HexColor("#1b7fc4")
    GREEN    = colors.HexColor("#39d353")
    YELLOW   = colors.HexColor("#e3b341")
    DARK     = colors.HexColor("#0d1117")
    GRAY     = colors.HexColor("#8b949e")
    LIGHT    = colors.HexColor("#eaf3fb")
    WHITE    = colors.white

    # ── Styles ──────────────────────────────────────────────────
    title_s  = ParagraphStyle("t", fontName="Helvetica-Bold",
                               fontSize=24, textColor=RED, spaceAfter=4)
    sub_s    = ParagraphStyle("s", fontName="Helvetica",
                               fontSize=10, textColor=GRAY, spaceAfter=2)
    head_s   = ParagraphStyle("h", fontName="Helvetica-Bold",
                               fontSize=13, textColor=BLUE,
                               spaceBefore=16, spaceAfter=6)
    body_s   = ParagraphStyle("b", fontName="Helvetica",
                               fontSize=10, spaceAfter=4)

    # ── Cover ───────────────────────────────────────────────────
    story.append(Paragraph("SENTINEL SECURITY REPORT", title_s))
    story.append(Paragraph(
        "Full Spectrum Cyber Operations Platform  ·  "
        "Educational Lab  ·  Authorized Testing Only", sub_s))
    story.append(HRFlowable(width="100%", thickness=2,
                             color=RED, spaceAfter=14))

    # ── Engagement Summary ──────────────────────────────────────
    story.append(Paragraph("Engagement Summary", head_s))
    summary_data = [
        ["Field",          "Value"],
        ["Operator",       operator],
        ["Scope",          scope],
        ["Report Date",    now],
        ["Risk Level",     risk["level"]],
        ["Risk Score",     f"{risk['score']}/100"],
        ["Total Alerts",   str(stats["total_alerts"])],
        ["Open Alerts",    str(stats["open_alerts"])],
        ["IOCs Analyzed",  str(stats["total_iocs"])],
        ["Simulations Run",str(stats["simulations"])],
        ["Anomalies Found",str(stats["anomalies"])],
    ]
    t = Table(summary_data, colWidths=[5*cm, 12*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",     (0,0),(-1,0), BLUE),
        ("TEXTCOLOR",      (0,0),(-1,0), WHITE),
        ("FONTNAME",       (0,0),(-1,0), "Helvetica-Bold"),
        ("BACKGROUND",     (0,1),(0,-1), LIGHT),
        ("FONTNAME",       (0,1),(0,-1), "Helvetica-Bold"),
        ("TEXTCOLOR",      (0,1),(0,-1), BLUE),
        ("FONTSIZE",       (0,0),(-1,-1), 10),
        ("ROWBACKGROUNDS", (0,1),(-1,-1), [WHITE, LIGHT]),
        ("GRID",           (0,0),(-1,-1), 0.5,
         colors.HexColor("#ccddee")),
        ("PADDING",        (0,0),(-1,-1), 8),
    ]))
    story.append(t)
    story.append(Spacer(1, 14))

    # ── MITRE ATT&CK Coverage ───────────────────────────────────
    story.append(Paragraph("MITRE ATT&CK Coverage", head_s))
    story.append(Paragraph(
        f"Techniques Detected: {coverage['detected_techniques']} / "
        f"{coverage['total_techniques']} "
        f"({coverage['coverage_pct']}% coverage)", body_s))
    mitre_data = [["Technique ID", "Name", "Tactic", "Frequency"]]
    for t_item in heatmap:
        if t_item["intensity"] != "none":
            mitre_data.append([
                t_item["id"], t_item["name"],
                t_item["tactic"], t_item["count"]
            ])
    if len(mitre_data) > 1:
        mt = Table(mitre_data, colWidths=[3*cm, 4.5*cm, 4*cm, 5.5*cm])
        mt.setStyle(TableStyle([
            ("BACKGROUND",     (0,0),(-1,0), RED),
            ("TEXTCOLOR",      (0,0),(-1,0), WHITE),
            ("FONTNAME",       (0,0),(-1,0), "Helvetica-Bold"),
            ("FONTNAME",       (0,1),(-1,-1),"Helvetica"),
            ("FONTSIZE",       (0,0),(-1,-1), 9),
            ("ROWBACKGROUNDS", (0,1),(-1,-1),
             [WHITE, colors.HexColor("#fff5f5")]),
            ("GRID",           (0,0),(-1,-1), 0.5,
             colors.HexColor("#ffcccc")),
            ("PADDING",        (0,0),(-1,-1), 6),
        ]))
        story.append(mt)
    story.append(Spacer(1, 14))

    # ── Recent Alerts ───────────────────────────────────────────
    story.append(Paragraph("Recent Security Alerts", head_s))
    alert_data = [["Time", "Severity", "Category", "Title"]]
    for a in alerts[:15]:
        sev_color = RED if a["severity"]=="HIGH" else (
            YELLOW if a["severity"]=="MEDIUM" else GREEN)
        alert_data.append([
            a["timestamp"][:16],
            a["severity"],
            a["category"][:15],
            a["title"][:40]
        ])
    at = Table(alert_data,
               colWidths=[3.5*cm, 2.5*cm, 3.5*cm, 7.5*cm])
    at.setStyle(TableStyle([
        ("BACKGROUND",     (0,0),(-1,0), DARK),
        ("TEXTCOLOR",      (0,0),(-1,0), WHITE),
        ("FONTNAME",       (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTNAME",       (0,1),(-1,-1),"Helvetica"),
        ("FONTSIZE",       (0,0),(-1,-1), 8),
        ("ROWBACKGROUNDS", (0,1),(-1,-1), [WHITE, LIGHT]),
        ("GRID",           (0,0),(-1,-1), 0.5,
         colors.HexColor("#ccddee")),
        ("PADDING",        (0,0),(-1,-1), 5),
    ]))
    story.append(at)
    story.append(Spacer(1, 20))
    story.append(HRFlowable(width="100%", thickness=1,
                             color=GRAY, spaceAfter=8))
    story.append(Paragraph(
        f"SENTINEL Platform v{Config.VERSION}  ·  "
        f"Author: {Config.AUTHOR}  ·  {now}  ·  "
        "Educational Use Only",
        ParagraphStyle("footer", fontName="Helvetica",
                       fontSize=8, textColor=GRAY, alignment=1)
    ))

    doc.build(story)
    buffer.seek(0)
    return send_file(buffer, mimetype="application/pdf",
                     as_attachment=True,
                     download_name=f"SENTINEL_Report_{now[:10]}.pdf")

# ════════════════════════════════════════════════════════════════════
#  BANNER & STARTUP
# ════════════════════════════════════════════════════════════════════

def banner():
    print("""
\033[91m
  ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
  ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
  ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
\033[0m
\033[93m  Full Spectrum Cyber Operations Platform\033[0m
\033[96m  Author  : Tejas Lokare\033[0m
\033[96m  Version : 1.0.0\033[0m
\033[91m  WARNING : Educational lab use only\033[0m
""")

if __name__ == "__main__":
    banner()
    log(f"SENTINEL starting on port {Config.PORT}...", "SUCCESS")
    log("Dashboard → http://127.0.0.1:9090", "INFO")
    log("Red Team  → http://127.0.0.1:9090/redteam", "INFO")
    log("Blue Team → http://127.0.0.1:9090/blueteam", "INFO")
    log("Threat Intel → http://127.0.0.1:9090/threatintel", "INFO")
    app.run(host="0.0.0.0", port=Config.PORT, debug=False)
