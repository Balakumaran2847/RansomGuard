"""RansomGuard dashboard.   Run:  streamlit run dashboard.py

Sections: Live monitor | Incidents | Model and evaluation | Demo lab | About
"""
import html
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import joblib
import pandas as pd
import plotly.graph_objects as go
import psutil
import streamlit as st

from guard import alerts
from guard.features import FEATURES

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
SANDBOX = ROOT / "demo_sandbox"
QUARANTINE = ROOT / "quarantine"
PIDFILE = ROOT / "data" / "guard.pid"
LOGFILE = ROOT / "data" / "guard_live.log"
RES = ROOT / "results"
TZ_OFFSET = time.localtime().tm_gmtoff

# palette ---------------------------------------------------------------
INK, PANEL, LINE = "#0C1424", "#131E33", "#22314D"
TEXT, MUTED = "#E6ECF5", "#8EA0BD"
SAFE, ALERT, WARN, INFO, VIOLET, TEAL = "#3DDBA5", "#FF5C5C", "#FFB454", "#6EA8FE", "#B79CFF", "#5CC8C2"

st.set_page_config(page_title="RansomGuard", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")

st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,500;12..96,700&family=Public+Sans:wght@400;500;600&display=swap');
:root {{ --ink:{INK}; --panel:{PANEL}; --line:{LINE}; --text:{TEXT}; --muted:{MUTED};
        --display:'Bricolage Grotesque','Public Sans',system-ui,-apple-system,'Segoe UI',sans-serif; --safe:{SAFE}; --alert:{ALERT}; --warn:{WARN}; --info:{INFO}; }}
html, body, [class*="css"], .stApp {{ font-family:'Public Sans', system-ui, sans-serif; color:var(--text); }}
.stApp {{ background:var(--ink); }}
#MainMenu, footer, [data-testid="stToolbar"], [data-testid="stDecoration"], header[data-testid="stHeader"] {{ display:none !important; }}
.block-container {{ padding:1.4rem 2.2rem 3rem; max-width:1500px; }}
h1,h2,h3,h4 {{ font-family:var(--display); letter-spacing:-0.01em; }}

/* brand bar */
.brand {{ display:flex; align-items:baseline; gap:14px; margin-bottom:.6rem; }}
.brand b {{ font-family:var(--display); font-size:26px; font-weight:700; }}
.brand span {{ color:var(--muted); font-size:14px; }}

/* tabs */
.stTabs [data-baseweb="tab-list"] {{ gap:28px; border-bottom:1px solid var(--line); }}
.stTabs [data-baseweb="tab"] {{ padding:10px 2px; background:transparent; font-size:15px; color:var(--muted); }}
.stTabs [aria-selected="true"] {{ color:var(--text); }}
.stTabs [data-baseweb="tab-highlight"] {{ background:var(--info); height:2px; }}

/* panels */
[data-testid="stVerticalBlockBorderWrapper"] {{ background:var(--panel); border:1px solid var(--line) !important; border-radius:10px; }}
.ptitle {{ font-family:var(--display); font-size:16px; font-weight:500; margin:2px 0 0; }}
.psub {{ color:var(--muted); font-size:13px; margin:0 0 6px; }}

/* hero */
.hero {{ display:flex; flex-direction:column; gap:4px; padding:6px 4px 0; }}
.hero h1 {{ font-size:46px; line-height:1.05; margin:6px 0 2px; font-weight:700; }}
.hero p {{ color:var(--muted); margin:0 0 4px; font-size:15px; max-width:70ch; }}
.pill {{ display:inline-flex; align-items:center; gap:8px; font-size:13px; color:var(--muted); }}
.dot {{ width:9px; height:9px; border-radius:50%; background:var(--muted); display:inline-block; }}
.hero.safe h1 {{ color:var(--safe); }}           .hero.safe .dot {{ background:var(--safe); }}
.hero.attack h1 {{ color:var(--alert); }}        .hero.attack .dot {{ background:var(--alert); animation:pulse 1.1s infinite; }}
.hero.neutralised h1 {{ color:var(--warn); }}    .hero.neutralised .dot {{ background:var(--warn); }}
.hero.offline h1 {{ color:var(--muted); }}
@keyframes pulse {{ 0% {{ box-shadow:0 0 0 0 rgba(255,92,92,.65); }} 100% {{ box-shadow:0 0 0 12px rgba(255,92,92,0); }} }}
@media (prefers-reduced-motion: reduce) {{ .hero.attack .dot {{ animation:none; }} }}

/* kpi */
.kpi {{ padding:2px 2px 0; }}
.kpi .v {{ font-family:var(--display); font-size:32px; font-weight:700; line-height:1.1; font-variant-numeric:tabular-nums; }}
.kpi .l {{ color:var(--muted); font-size:13px; margin-top:2px; }}
.kpi .v.bad {{ color:var(--alert); }} .kpi .v.good {{ color:var(--safe); }}

/* badges and rows */
.badge {{ display:inline-block; padding:2px 10px; border-radius:20px; font-size:12px; font-weight:600; }}
.badge.HIGH {{ background:rgba(255,92,92,.16); color:{ALERT}; }}
.badge.MEDIUM {{ background:rgba(255,180,84,.16); color:{WARN}; }}
.badge.LOW {{ background:rgba(110,168,254,.16); color:{INFO}; }}
.kv {{ display:grid; grid-template-columns:120px 1fr; row-gap:8px; font-size:14px; margin-top:6px; }}
.kv div:nth-child(odd) {{ color:var(--muted); }}
.kv code {{ font-size:12px; color:var(--text); background:#0C1424; padding:2px 6px; border-radius:4px; word-break:break-all; }}

/* pipeline (About) */
.pipe {{ display:flex; gap:10px; flex-wrap:wrap; align-items:stretch; padding-bottom:14px; }}
.step {{ flex:1 1 180px; border:1px solid var(--line); border-radius:10px; padding:14px; background:#0F1A2E; }}
.step b {{ font-family:var(--display); font-size:16px; display:block; margin-bottom:4px; }}
.step span {{ color:var(--muted); font-size:13px; line-height:1.45; display:block; }}
.arrow {{ align-self:center; color:var(--muted); font-size:20px; }}
.note {{ color:var(--muted); font-size:13px; }}
.stButton>button {{ border-radius:8px; border:1px solid var(--line); background:#17243C; color:var(--text); font-weight:500; }}
.stButton>button:hover {{ border-color:var(--info); color:#fff; }}
.stButton>button[kind="primary"] {{ background:var(--info); color:#07101F; border:none; font-weight:600; }}
</style>
""", unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
def txt(v, default="-"):
    """Database NULLs arrive as NaN; show a default instead and escape anything shown inside HTML."""
    if v is None or (isinstance(v, float) and pd.isna(v)) or str(v) == "":
        return default
    return html.escape(str(v))


def local_time(ts):
    return pd.to_datetime(ts, unit="s") + pd.Timedelta(seconds=TZ_OFFSET)


def kpi(col, label, value, tone=""):
    col.markdown(f"<div class='kpi'><div class='v {tone}'>{value}</div><div class='l'>{label}</div></div>",
                 unsafe_allow_html=True)


def ptitle(title, sub=""):
    st.markdown(f"<div class='ptitle'>{title}</div>" + (f"<div class='psub'>{sub}</div>" if sub else ""),
                unsafe_allow_html=True)


def style(fig, h=250):
    fig.update_layout(
        height=h, margin=dict(l=4, r=4, t=10, b=4), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=MUTED, family="Public Sans, sans-serif", size=12),
        legend=dict(orientation="h", y=1.16, x=0, bgcolor="rgba(0,0,0,0)"),
        xaxis=dict(gridcolor=LINE, zeroline=False, showline=False),
        yaxis=dict(gridcolor=LINE, zeroline=False, showline=False),
        hoverlabel=dict(bgcolor=PANEL, bordercolor=LINE, font_color=TEXT))
    return fig


def read_db(n=90):
    c = alerts.conn()
    w = pd.read_sql(f"SELECT * FROM windows ORDER BY ts DESC LIMIT {int(n)}", c).sort_values("ts").reset_index(drop=True)
    a = pd.read_sql("SELECT * FROM alerts ORDER BY ts DESC LIMIT 500", c)
    c.close()
    w["time"] = local_time(w["ts"])       # unconditional: empty frames must still have a time column
    a["time"] = local_time(a["ts"])
    return w, a


def get_state(w, a):
    now = time.time()
    if w.empty or now - w["ts"].iloc[-1] > 6:
        return "offline"
    if w.tail(3)["ransomware"].any():
        return "attack"
    if not a.empty and now - a["ts"].iloc[0] < 25 and a["action"].iloc[0] in ("TERMINATED", "DRY_RUN_WOULD_KILL"):
        return "neutralised"
    return "safe"


def guard_running():
    try:
        pid = int(PIDFILE.read_text())
        p = psutil.Process(pid)
        return p.is_running() and p.status() != psutil.STATUS_ZOMBIE and "run_live" in " ".join(p.cmdline())
    except Exception:
        return False


# ------------------------------------------------------------------ header
st.markdown("<div class='brand'><b>RansomGuard</b><span>AI-powered ransomware detection and prevention · ITA1427 Ethical Hacking</span></div>",
            unsafe_allow_html=True)
tab_live, tab_inc, tab_model, tab_demo, tab_about = st.tabs(
    ["Live monitor", "Incidents", "Model and evaluation", "Demo lab", "About"])


# ------------------------------------------------------------------ live monitor
@st.fragment(run_every=2)
def live_monitor():
    w, a = read_db(st.session_state.get("hist", 90))
    state = get_state(w, a)
    age = int(time.time() - w["ts"].iloc[-1]) if not w.empty else None

    headline, sub = {
        "offline": ("Monitor offline", "No data in the last few seconds. Start the guard from the Demo lab tab, or run run_live.py."),
        "safe": ("System protected", "File, process and entropy behaviour looks normal across the last windows."),
        "attack": ("Ransomware activity detected", "Many files are being rewritten as high-entropy (encrypted-looking) data."),
        "neutralised": ("Threat stopped", ""),
    }[state]
    if state == "neutralised":
        r = a.iloc[0]
        dry = r["action"] == "DRY_RUN_WOULD_KILL"
        sub = (f"{txt(r['process'], 'The process')} (PID {int(r['pid']) if pd.notna(r['pid']) else '?'}) was "
               f"{'flagged for termination (detect-only mode, nothing was changed)' if dry else 'terminated'} "
               f"{int(time.time() - r['ts'])} s ago. "
               + ("" if dry else f"{int(r['quarantined'])} encrypted files were moved to quarantine."))
    if state == "attack":
        pid = w["pid"].dropna()
        if len(pid):
            sub += f" Most write activity comes from PID {int(pid.iloc[-1])}."
    pilltext = "Offline" if state == "offline" else f"Live, updated {age} s ago"

    with st.container(border=True):
        st.markdown(f"<div class='hero {state}'><div class='pill'><span class='dot'></span>{pilltext}</div>"
                    f"<h1>{headline}</h1><p>{sub}</p></div>", unsafe_allow_html=True)
        fig = go.Figure()
        if not w.empty:
            fig.add_trace(go.Scatter(x=w["time"], y=w["confidence"], mode="lines", name="Threat confidence",
                                     line=dict(color=INFO, width=2.4, shape="spline", smoothing=0.4),
                                     fill="tozeroy", fillcolor="rgba(110,168,254,0.12)",
                                     hovertemplate="%{y:.0%}<extra></extra>"))
            hot = w[w["ransomware"] == 1]
            fig.add_trace(go.Scatter(x=hot["time"], y=hot["confidence"], mode="markers", name="Flagged window",
                                     marker=dict(color=ALERT, size=9, line=dict(color=INK, width=1.5)),
                                     hovertemplate="Flagged: %{y:.0%}<extra></extra>"))
            for _, r in a[a["time"] >= w["time"].iloc[0]].head(6).iterrows():
                fig.add_vline(x=r["time"], line=dict(color=WARN, width=1, dash="dot"))
                fig.add_annotation(x=r["time"], y=1.08, text="alert" if r["action"] == "DRY_RUN_WOULD_KILL" else "process stopped", showarrow=False, font=dict(color=WARN, size=11))
        fig.add_hline(y=0.5, line=dict(color=MUTED, width=1, dash="dash"),
                      annotation_text="alert threshold", annotation_font_color=MUTED, annotation_position="bottom right")
        style(fig, 210)
        fig.update_yaxes(range=[0, 1.12], tickformat=".0%", title=None)
        st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

    # KPI strip
    k = st.columns(6)
    kpi(k[0], "Windows analysed", f"{len(w):,}" if not w.empty else "0")
    kpi(k[1], "Alerts raised", f"{len(a)}", "bad" if len(a) else "")
    kpi(k[2], "Processes stopped", f"{int((a['action'] == 'TERMINATED').sum()) if not a.empty else 0}", "good" if (not a.empty and (a['action'] == 'TERMINATED').any()) else "")
    kpi(k[3], "Files quarantined", f"{int(a.loc[a['action'] != 'DRY_RUN_WOULD_KILL', 'quarantined'].sum()) if not a.empty else 0}")
    kpi(k[4], "Avg detection time", f"{a['detect_ms'].mean():.0f} ms" if not a.empty else "-")
    kpi(k[5], "Avg response time", f"{a['response_ms'].mean():.0f} ms" if not a.empty else "-")
    st.write("")

    c1, c2 = st.columns(2)
    with c1, st.container(border=True):
        ptitle("File entropy", "Average randomness of written files. Encrypted data sits near 8 bits per byte.")
        f = go.Figure()
        if not w.empty:
            f.add_hrect(y0=7.0, y1=8.2, fillcolor="rgba(255,92,92,0.09)", line_width=0)
            f.add_trace(go.Scatter(x=w["time"], y=w["avg_entropy"], name="Average", line=dict(color=INFO, width=2.2)))
            f.add_trace(go.Scatter(x=w["time"], y=w["max_entropy"], name="Highest file", line=dict(color=VIOLET, width=1.2, dash="dot")))
        style(f, 250)
        f.update_yaxes(range=[0, 8.2], title="bits per byte")
        st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
    with c2, st.container(border=True):
        ptitle("File activity per second", "What the monitor sees changing in the protected folder.")
        f = go.Figure()
        if not w.empty:
            for col, name, colr in [("files_modified", "Modified", INFO), ("files_created", "Created", TEAL),
                                    ("files_renamed", "Renamed", VIOLET), ("files_deleted", "Deleted", WARN)]:
                f.add_trace(go.Bar(x=w["time"], y=w[col], name=name, marker_color=colr))
        style(f, 250)
        f.update_layout(barmode="stack", bargap=0.15)
        st.plotly_chart(f, width="stretch", config={"displayModeBar": False})

    c3, c4, c5 = st.columns([1.1, 1, 1.4])
    with c3, st.container(border=True, height=300):
        ptitle("Suspected process")
        if a.empty:
            st.markdown("<div class='note'>No suspicious process yet. When an alert fires, the process responsible appears here with the action taken.</div>", unsafe_allow_html=True)
        else:
            r = a.iloc[0]
            st.markdown(
                f"<div class='kv'><div>Severity</div><div><span class='badge {r['severity']}'>{r['severity']}</span></div>"
                f"<div>Process</div><div>{txt(r['process'], 'unknown')}</div>"
                f"<div>PID</div><div>{int(r['pid']) if pd.notna(r['pid']) else 'unknown'}</div>"
                f"<div>Confidence</div><div>{r['confidence']:.0%}</div>"
                f"<div>Action</div><div>{str(r['action']).replace('_', ' ').lower()}</div>"
                f"<div>Command</div><div><code>{txt(r['cmdline'])[:90]}</code></div></div>", unsafe_allow_html=True)
    with c4, st.container(border=True, height=300):
        ptitle("System load")
        f = go.Figure()
        if not w.empty:
            f.add_trace(go.Scatter(x=w["time"], y=w["cpu"], name="CPU", line=dict(color=TEAL, width=1.8)))
            f.add_trace(go.Scatter(x=w["time"], y=w["mem"], name="Memory", line=dict(color=VIOLET, width=1.8)))
        style(f, 240)
        f.update_yaxes(range=[0, 100], ticksuffix="%")
        st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
    with c5, st.container(border=True, height=300):
        ptitle("Latest windows")
        if w.empty:
            st.markdown("<div class='note'>Waiting for data.</div>", unsafe_allow_html=True)
        else:
            t = w.tail(7).iloc[::-1][["time", "confidence", "files_modified", "files_renamed", "avg_entropy"]].copy()
            t["time"] = t["time"].dt.strftime("%H:%M:%S")
            st.dataframe(t, hide_index=True, width="stretch", height=225, column_config={
                "time": "Time", "confidence": st.column_config.ProgressColumn("Threat", min_value=0, max_value=1, format="percent"),
                "files_modified": "Modified", "files_renamed": "Renamed", "avg_entropy": st.column_config.NumberColumn("Entropy", format="%.2f")})


with tab_live:
    h1, h2 = st.columns([6, 1.4])
    h2.selectbox("History shown", [60, 90, 180, 360], index=1, key="hist", format_func=lambda n: f"Last {n} s",
                 label_visibility="collapsed")
    live_monitor()


# ------------------------------------------------------------------ incidents
@st.fragment(run_every=3)
def incidents():
    _, a = read_db(10)
    if a.empty:
        st.markdown("<div class='note' style='padding:30px 4px'>No incidents recorded. Run an attack from the Demo lab tab and every detection will be listed here with the response taken.</div>", unsafe_allow_html=True)
        return
    k = st.columns(4)
    kpi(k[0], "Incidents", len(a))
    kpi(k[1], "High severity", int((a["severity"] == "HIGH").sum()), "bad" if (a["severity"] == "HIGH").any() else "")
    kpi(k[2], "Processes terminated", int((a["action"] == "TERMINATED").sum()), "good")
    kpi(k[3], "Files quarantined", int(a.loc[a["action"] != "DRY_RUN_WOULD_KILL", "quarantined"].sum()))
    st.write("")
    left, right = st.columns([1.7, 1])
    with left, st.container(border=True):
        ptitle("Incident log", "Newest first. Every alert, the process behind it and what the system did.")
        sev = st.multiselect("Severity", ["HIGH", "MEDIUM", "LOW"], default=["HIGH", "MEDIUM", "LOW"], label_visibility="collapsed")
        t = a[a["severity"].isin(sev)].copy()
        t["Time"] = t["time"].dt.strftime("%d %b %H:%M:%S")
        t["Action"] = t["action"].str.replace("_", " ").str.lower()
        st.dataframe(t[["Time", "severity", "confidence", "process", "pid", "Action", "quarantined", "detect_ms", "response_ms"]],
                     hide_index=True, width="stretch", height=int(min(330, 42 + 36 * len(t))), column_config={
            "severity": "Severity", "confidence": st.column_config.ProgressColumn("Confidence", min_value=0, max_value=1, format="percent"),
            "process": "Process", "pid": "PID", "quarantined": "Quarantined",
            "detect_ms": st.column_config.NumberColumn("Detect (ms)", format="%.1f"),
            "response_ms": st.column_config.NumberColumn("Respond (ms)", format="%.1f")})
        st.download_button("Download incident report (CSV)", a.drop(columns=["time"]).to_csv(index=False), "incident_report.csv")
    with right, st.container(border=True):
        ptitle("Severity mix")
        counts = a["severity"].value_counts()
        f = go.Figure(go.Pie(labels=counts.index, values=counts.values, hole=0.62, sort=False,
                             marker=dict(colors=[{"HIGH": ALERT, "MEDIUM": WARN, "LOW": INFO}[s] for s in counts.index], line=dict(color=PANEL, width=3)),
                             textinfo="value", hovertemplate="%{label}: %{value}<extra></extra>"))
        style(f, 220)
        f.add_annotation(text=f"<b>{len(a)}</b>", showarrow=False, font=dict(size=30, color=TEXT))
        f.update_layout(showlegend=True, legend=dict(orientation="h", y=-0.05))
        st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
    b1, b2 = st.columns(2)
    with b1, st.container(border=True):
        ptitle("Speed of detection and response", "Milliseconds per incident. The attack-to-alert delay is one 1-second monitoring window.")
        f = go.Figure()
        d = a.head(25).iloc[::-1]
        f.add_trace(go.Bar(x=d["time"], y=d["detect_ms"], name="Detect", marker_color=INFO))
        f.add_trace(go.Bar(x=d["time"], y=d["response_ms"], name="Respond", marker_color=TEAL))
        style(f, 240)
        f.update_layout(barmode="group")
        st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
    with b2, st.container(border=True):
        ptitle("Quarantine", "Encrypted files moved out of the protected folder.")
        files = sorted(QUARANTINE.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True) if QUARANTINE.exists() else []
        if not files:
            st.markdown("<div class='note'>Quarantine folder is empty.</div>", unsafe_allow_html=True)
        else:
            st.markdown(f"<div class='kpi'><div class='v'>{len(files)}</div><div class='l'>files held, {sum(p.stat().st_size for p in files)/1024:.0f} KB</div></div>", unsafe_allow_html=True)
            st.dataframe(pd.DataFrame({"File": [p.name for p in files[:50]], "Size (KB)": [round(p.stat().st_size / 1024, 1) for p in files[:50]]}),
                         hide_index=True, width="stretch", height=150)


with tab_inc:
    incidents()


# ------------------------------------------------------------------ model and evaluation
with tab_model:
    summ = pd.read_csv(RES / "summary.csv") if (RES / "summary.csv").exists() else None
    per = pd.read_csv(RES / "per_scenario.csv") if (RES / "per_scenario.csv").exists() else None
    resp = pd.read_csv(RES / "response_summary.csv") if (RES / "response_summary.csv").exists() else None
    if summ is None:
        st.info("No evaluation results found. Run evaluate.py and eval_response.py to generate them.")
    else:
        st.markdown("<div class='note' style='margin:6px 0 10px'>All numbers come from simulated ransomware in a sandbox. Models were scored on attack styles and benign workloads they never trained on.</div>", unsafe_allow_html=True)
        loo = summ[(summ.algo == "RandomForest") & (summ.model.str.startswith("Leave"))].iloc[0]
        k = st.columns(6)
        kpi(k[0], "Precision", f"{loo.precision:.1%}")
        kpi(k[1], "Recall", f"{loo.recall:.1%}")
        kpi(k[2], "F1 score", f"{loo.f1:.3f}")
        kpi(k[3], "False-positive rate", f"{loo.false_positive_rate:.1%}")
        if resp is not None:
            kpi(k[4], "Files saved (live test)", f"{(1 - resp.with_guard.sum() / resp.no_defence.sum()):.0%}", "good")
            kpi(k[5], "Time to terminate", f"{resp.ttk.mean():.1f} s")
        st.write("")
        l, r = st.columns(2)
        if per is not None:
            p = per[(per.algo == "RandomForest") & (per.model.str.startswith("Leave"))].copy()
            p["name"] = p.scenario.str.split("-", n=1).str[1]
            with l, st.container(border=True):
                ptitle("Detection on unseen attack styles", "Share of attack windows flagged, with that style held out of training.")
                d = p[p.type == "attack"].sort_values("window_alert_rate")
                f = go.Figure(go.Bar(y=d["name"], x=d["window_alert_rate"], orientation="h", marker_color=INFO,
                                     text=[f"{v:.0%}" for v in d["window_alert_rate"]], textposition="outside"))
                style(f, 300)
                f.update_xaxes(range=[0, 1.15], tickformat=".0%")
                st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
            with r, st.container(border=True):
                ptitle("False alarms on heavy normal workloads", "Share of windows wrongly flagged. Lower is better.")
                d = p[p.type == "benign"].sort_values("window_alert_rate")
                f = go.Figure(go.Bar(y=d["name"], x=d["window_alert_rate"], orientation="h", marker_color=WARN,
                                     text=[f"{v:.0%}" for v in d["window_alert_rate"]], textposition="outside"))
                style(f, 300)
                f.update_xaxes(range=[0, 1.15], tickformat=".0%")
                st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
        l, r = st.columns(2)
        if resp is not None:
            with l, st.container(border=True):
                ptitle("Damage with and without the guard", "Files damaged out of 200 in live trials.")
                d = resp.sort_values("with_guard")
                f = go.Figure()
                f.add_trace(go.Bar(x=d["attack"], y=d["no_defence"], name="No defence", marker_color=ALERT))
                f.add_trace(go.Bar(x=d["attack"], y=d["with_guard"], name="With RansomGuard", marker_color=SAFE))
                style(f, 300)
                f.update_layout(barmode="group")
                st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
        mp = ROOT / "models" / "rf.joblib"
        if mp.exists():
            with r, st.container(border=True):
                ptitle("What the model looks at", "Feature importance in the final Random Forest.")
                imp = pd.Series(joblib.load(mp).feature_importances_, FEATURES).sort_values().tail(10)
                f = go.Figure(go.Bar(y=imp.index, x=imp.values, orientation="h", marker_color=VIOLET))
                style(f, 300)
                st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
        i1, i2 = st.columns(2)
        roc_p, cm_p = RES / "roc_points.csv", RES / "confusion.csv"
        if roc_p.exists():
            with i1, st.container(border=True):
                ptitle("ROC curve on unseen scenarios", "Closer to the top-left corner is better.")
                rc = pd.read_csv(roc_p)
                f = go.Figure()
                for (name, g), colr in zip(rc.groupby("model", sort=False), [ALERT, INFO]):
                    f.add_trace(go.Scatter(x=g["fpr"], y=g["tpr"], name=f"{name} (AUC {g['auc'].iloc[0]:.3f})", line=dict(color=colr, width=2.4, shape="hv")))
                f.add_trace(go.Scatter(x=[0, 1], y=[0, 1], showlegend=False, line=dict(color=MUTED, dash="dash", width=1)))
                style(f, 330)
                f.update_xaxes(title="False positive rate", range=[0, 1])
                f.update_yaxes(title="True positive rate", range=[0, 1.02])
                f.update_layout(legend=dict(orientation="h", y=-0.28, x=0))
                st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
        if cm_p.exists():
            with i2, st.container(border=True):
                ptitle("Confusion matrix", "Windows classified on unseen scenarios (Random Forest).")
                cm = pd.read_csv(cm_p)
                from plotly.subplots import make_subplots
                f = make_subplots(rows=1, cols=2, subplot_titles=list(cm["model"]), horizontal_spacing=0.12)
                for i, r in cm.iterrows():
                    z = [[r.tn, r.fp], [r.fn, r.tp]]
                    f.add_trace(go.Heatmap(z=z, x=["Normal", "Ransomware"], y=["Normal", "Ransomware"], showscale=False,
                                           colorscale=[[0, "#0F1A2E"], [1, "#3B6FD4"]], text=z, texttemplate="%{text}",
                                           textfont=dict(size=18, color=TEXT), hovertemplate="Actual %{y}, predicted %{x}: %{z}<extra></extra>"), row=1, col=i + 1)
                    f.update_xaxes(title="Predicted", row=1, col=i + 1)
                    f.update_yaxes(title="Actual" if i == 0 else None, autorange="reversed",
                                   showticklabels=(i == 0), row=1, col=i + 1)
                style(f, 330)
                f.update_layout(margin=dict(l=4, r=4, t=42, b=4))
                f.update_annotations(font=dict(color=TEXT, size=13))
                st.plotly_chart(f, width="stretch", config={"displayModeBar": False})
        with st.expander("Known limitations"):
            st.markdown("""
- Ransomware is simulated. Real samples and the RanSMAP dataset are not yet part of the evaluation.
- Detection works in 1-second windows, so an attack that finishes in under a second cannot be stopped.
- Compressing and deleting files (log rotation) looks very similar to encrypting and deleting them, and is the main source of false alarms.
- The training set is small (about 1,100 windows from one machine).
""")


# ------------------------------------------------------------------ demo lab
def start_guard(respond):
    SANDBOX.mkdir(exist_ok=True)
    cmd = [sys.executable, "run_live.py", str(SANDBOX), "100000"] + ([] if respond else ["--dry-run"])
    LOGFILE.parent.mkdir(exist_ok=True)
    p = subprocess.Popen(cmd, cwd=ROOT, stdout=open(LOGFILE, "w"), stderr=subprocess.STDOUT)
    threading.Thread(target=p.wait, daemon=True).start()     # reap the child so it never lingers as a zombie
    PIDFILE.write_text(str(p.pid))


def stop_guard():
    try:
        psutil.Process(int(PIDFILE.read_text())).terminate()
    except Exception:
        pass


ATTACKS = {
    "Rename files to .locked": ("simulator.ransomware_sim", []),
    "Encrypt files in place": ("simulator.ransomware_sim", ["--inplace"]),
    "Copy encrypted, delete original": ("simulator.variants_sim", ["--mode", "copydelete"]),
    "Partial encryption": ("simulator.variants_sim", ["--mode", "partial"]),
    "XOR stream cipher": ("simulator.variants_sim", ["--mode", "xorstream"]),
    "Base64 evasion": ("simulator.variants_sim", ["--mode", "b64evasive"]),
}
BENIGN = {"Everyday editing": ("simulator.benign_sim", ["--duration", "15", "--intensity", "busy"]),
          "Zip many files": ("simulator.benign_heavy", ["--mode", "zipbulk", "--duration", "12"]),
          "Save photos": ("simulator.benign_heavy", ["--mode", "mediawrite", "--duration", "12"]),
          "Back up the folder": ("simulator.benign_heavy", ["--mode", "backup", "--duration", "12"]),
          "Install or build software": ("simulator.benign_heavy", ["--mode", "compile", "--duration", "12"])}


def launch(mod, args):
    p = subprocess.Popen([sys.executable, "-m", mod, str(SANDBOX), *args], cwd=ROOT,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    threading.Thread(target=p.wait, daemon=True).start()
    return p


def busy_with(key):
    p = st.session_state.get(key)
    return p is not None and p.poll() is None


with tab_demo:
    st.markdown("<div class='note' style='margin:6px 0 12px'>Run a safe, sandboxed demo. The attack tools only touch the demo_sandbox folder and refuse to run anywhere else.</div>", unsafe_allow_html=True)
    L, R = st.columns([1, 1.15])
    with L:
        with st.container(border=True):
            ptitle("1. Prepare the sandbox")
            exists = SANDBOX.exists()
            n_files = sum(len(f) for _, _, f in os.walk(SANDBOX)) - 1 if exists else 0
            st.markdown(f"<div class='psub'>{'%d files in demo_sandbox' % max(n_files, 0) if exists else 'No sandbox yet'}</div>", unsafe_allow_html=True)
            if st.button("Create fresh sandbox (300 files)"):
                if guard_running():
                    stop_guard()
                for key in ("attack_proc", "benign_proc"):       # stop anything still writing into the folder
                    proc = st.session_state.get(key)
                    if proc is not None and proc.poll() is None:
                        proc.terminate()
                time.sleep(0.8)
                from simulator.sandbox import make_sandbox
                make_sandbox(str(SANDBOX), 300)
                shutil.rmtree(QUARANTINE, ignore_errors=True)
                st.rerun()
        with st.container(border=True):
            ptitle("2. Start the guard")
            running = guard_running()
            st.markdown(f"<div class='psub'>{'Guard is running' if running else 'Guard is stopped'}</div>", unsafe_allow_html=True)
            mode = st.radio("Mode", ["Detect and respond", "Detect only"], horizontal=True, label_visibility="collapsed")
            b1, b2 = st.columns(2)
            if b1.button("Start guard", type="primary", disabled=running or not SANDBOX.exists()):
                start_guard(mode == "Detect and respond")
                time.sleep(1.2)
                st.rerun()
            if b2.button("Stop guard", disabled=not running):
                stop_guard()
                time.sleep(0.6)
                st.rerun()
        @st.fragment(run_every=2)
        def run_panel():
            with st.container(border=True):
                ptitle("3. Run something")
                normal_running = busy_with("benign_proc")
                kind = st.selectbox("Simulated ransomware", list(ATTACKS))
                speed = st.select_slider("Attack speed", ["slow", "medium", "fast"], value="slow")
                if st.button("Launch simulated attack", disabled=not SANDBOX.exists() or normal_running):
                    mod, args = ATTACKS[kind]
                    st.session_state["attack_proc"] = launch(mod, args + ["--speed", speed])
                if normal_running:
                    st.markdown("<div class='note'>A normal workload is still running. Wait for it to finish so the demo shows one clear event at a time.</div>", unsafe_allow_html=True)
                nb = st.selectbox("Normal workload", list(BENIGN))
                if st.button("Run normal workload", disabled=not SANDBOX.exists() or normal_running or busy_with("attack_proc")):
                    mod, args = BENIGN[nb]
                    st.session_state["benign_proc"] = launch(mod, args)
        run_panel()
        with st.container(border=True):
            ptitle("Clear history")
            if st.button("Clear alerts and charts"):
                c = alerts.conn()
                c.execute("DELETE FROM windows")
                c.execute("DELETE FROM alerts")
                c.commit()
                c.close()
                st.rerun()
    with R:
        with st.container(border=True):
            ptitle("Suggested demo for the panel")
            st.markdown("""
1. Create a sandbox, then start the guard in **Detect and respond** mode.
2. Run a **normal workload** such as zipping or saving photos. Open the Live monitor tab: the status stays green even though entropy rises.
3. Launch **Encrypt files in place** at slow speed (fast computers finish a medium attack in about 3 seconds). The status turns red within a second, the process is terminated, and the files are quarantined.
4. Open **Incidents** to show the process, severity, confidence and response time.
5. Open **Model and evaluation** to show how well it holds up on attacks it was not trained on.
""")
        @st.fragment(run_every=2)
        def guard_log():
            with st.container(border=True):
                ptitle("Guard output", "Live text from the running guard.")
                txt = LOGFILE.read_text()[-1600:] if LOGFILE.exists() else "Guard has not been started."
                st.code("\n".join(txt.splitlines()[-12:]) or "Waiting for output.", language=None)
        guard_log()


# ------------------------------------------------------------------ about
with tab_about:
    with st.container(border=True):
        ptitle("How RansomGuard works", "Ransomware is recognised by what it does to files, not by a signature, so new variants can still be caught.")
        st.markdown("""
<div class='pipe'>
<div class='step'><b>Monitor</b><span>Watches the protected folder and the machine: file events, entropy, CPU, memory, per-process writes, network connections.</span></div>
<div class='arrow'>&rarr;</div>
<div class='step'><b>Extract features</b><span>Every second becomes a window of file-behaviour features (entropy, renames, files converted or replaced) plus a 5-second history. Machine load is shown but never used to decide.</span></div>
<div class='arrow'>&rarr;</div>
<div class='step'><b>Classify</b><span>Random Forest and Decision Tree vote on normal or ransomware, producing a confidence score and severity.</span></div>
<div class='arrow'>&rarr;</div>
<div class='step'><b>Respond</b><span>Finds the writing process, terminates it, and quarantines files that now look encrypted.</span></div>
<div class='arrow'>&rarr;</div>
<div class='step'><b>Report</b><span>Logs every alert with timing to a database, and shows it here.</span></div>
</div>""", unsafe_allow_html=True)
    a1, a2 = st.columns(2)
    with a1, st.container(border=True):
        ptitle("Project modules")
        st.markdown("""
**Module 1: System activity monitoring.** Behavioural data collection with psutil and watchdog.

**Module 2: AI-based detection.** Entropy and rename analysis, Random Forest and Decision Tree classification.

**Module 3: Early warning and response.** Severity levels, process termination, quarantine and reporting.
""")
    with a2, st.container(border=True):
        ptitle("Team")
        st.markdown("""
B Rakshitha (192324004)
V Yaswini Reddy (192324021)
Komal Agadkar (1911260301)

Supervised by Dr. K. Anbazhagan. Course ITA1427, Ethical Hacking.
""")
