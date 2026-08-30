import os
import yaml
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from log_parser import parse_web_log, parse_auth_log
from ai_analyzer import generate_offline_triage, analyze_with_gemini

# Page Configuration
st.set_page_config(
    page_title="Argus LogSentinel AI - Enterprise SOC Triage Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load Configuration
config_path = os.path.join(os.path.dirname(__file__), "config.yaml")
config = {}
if os.path.exists(config_path):
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
    except Exception:
        config = {}

# Custom Styling
st.markdown("""
<style>
    .main-header {
        font-size: 2.1rem;
        font-weight: 700;
        color: #38bdf8;
        margin-bottom: 0.1rem;
    }
    .sub-header {
        font-size: 0.95rem;
        color: #94a3b8;
        margin-bottom: 1.2rem;
    }
    .status-badge {
        background-color: #064e3b;
        color: #34d399;
        padding: 4px 10px;
        border-radius: 9999px;
        font-size: 0.8rem;
        font-weight: 600;
        display: inline-block;
        margin-bottom: 1rem;
    }
    .metric-card {
        background-color: #0f172a;
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 12px;
    }
</style>
""", unsafe_allow_html=True)

# Header Section
st.markdown('<div class="main-header">🛡️ Argus LogSentinel AI <span style="font-size: 1rem; color: #64748b;">v1.2.4 (Enterprise)</span></div>', unsafe_allow_html=True)
st.markdown('<div class="sub-header">Automated Threat Detection, MITRE ATT&CK Classification & Incident Triage Engine</div>', unsafe_allow_html=True)
st.markdown('<span class="status-badge">● Engine Online | Detection Rules: v1.2.4 Active | Environment: Production</span>', unsafe_allow_html=True)

# Sidebar Configuration
st.sidebar.title("🛠️ SOC Data Ingestion")

sample_dir = os.path.join(os.path.dirname(__file__), "sample_logs")
sample_web_path = os.path.join(sample_dir, "web_access.log")
sample_auth_path = os.path.join(sample_dir, "auth_ssh.log")

data_source = st.sidebar.radio(
    "Data Source Feed:",
    [
        "🌐 Production Web Access Log (Nginx/Apache)", 
        "🔑 Linux Authentication Log (OpenSSH/Syslog)", 
        "📁 Ingest Custom Log Stream (.log, .txt)"
    ]
)

uploaded_file = None
log_content = ""
log_type = "web"

if data_source == "🌐 Production Web Access Log (Nginx/Apache)":
    log_type = "web"
    if os.path.exists(sample_web_path):
        with open(sample_web_path, "r", encoding="utf-8") as f:
            log_content = f.read()
elif data_source == "🔑 Linux Authentication Log (OpenSSH/Syslog)":
    log_type = "auth"
    if os.path.exists(sample_auth_path):
        with open(sample_auth_path, "r", encoding="utf-8") as f:
            log_content = f.read()
else:
    uploaded_file = st.sidebar.file_uploader("Upload Log Stream File", type=["log", "txt"])
    log_type_choice = st.sidebar.selectbox("Log Protocol / Schema:", ["Nginx / Apache HTTP Access Log", "Linux OpenSSH / Auth Log"])
    log_type = "web" if "Nginx" in log_type_choice else "auth"
    if uploaded_file is not None:
        log_content = uploaded_file.read().decode("utf-8", errors="ignore")

st.sidebar.markdown("---")
st.sidebar.subheader("⚙️ AI Triage Provider")
gemini_api_key = st.sidebar.text_input("LLM API Token (Optional):", type="password", help="Leave blank to use local high-performance Heuristic Rule Engine.")
if not gemini_api_key:
    st.sidebar.caption("⚡ *Local Heuristic & Threat Intel Engine active (Air-gapped ready)*")

# Check log content
if not log_content.strip():
    st.info("👈 Please select a data feed or upload a log file to begin automated threat triage.")
    st.stop()

# Parse logs
if log_type == "web":
    df = parse_web_log(log_content)
else:
    df = parse_auth_log(log_content)

if df.empty:
    st.warning("⚠️ No valid log entries parsed matching the selected schema.")
    st.stop()

# KPI Metrics Calculation
total_events = len(df)
suspicious_df = df[df["Severity"].isin(["MEDIUM", "HIGH", "CRITICAL"])]
threat_count = len(suspicious_df)
unique_attackers = suspicious_df["Source IP"].nunique() if not suspicious_df.empty and "Source IP" in df.columns else 0

if "CRITICAL" in df["Severity"].values:
    max_sev_label = "🔴 CRITICAL"
elif "HIGH" in df["Severity"].values:
    max_sev_label = "🟠 HIGH"
elif "MEDIUM" in df["Severity"].values:
    max_sev_label = "🟡 MEDIUM"
else:
    max_sev_label = "🟢 NORMAL"

# Display KPI
col1, col2, col3, col4 = st.columns(4)
with col1:
    st.metric(label="Total Ingested Events", value=f"{total_events:,}")
with col2:
    st.metric(label="Threat Incidents Detected", value=f"{threat_count:,}", delta=f"{round((threat_count/total_events)*100, 1)}% Threat Ratio" if total_events else "0%")
with col3:
    st.metric(label="Unique Offending IPs", value=f"{unique_attackers}")
with col4:
    st.metric(label="Peak Severity Level", value=max_sev_label)

st.markdown("---")

# Visual Analytics
c1, c2 = st.columns([1, 1])

with c1:
    st.subheader("📊 Threat Distribution by Attack Vector")
    attack_counts = df["Attack Type"].value_counts().reset_index()
    attack_counts.columns = ["Attack Type", "Count"]
    
    fig_attack = px.pie(
        attack_counts, 
        values="Count", 
        names="Attack Type", 
        hole=0.45,
        color_discrete_sequence=px.colors.qualitative.Pastel
    )
    fig_attack.update_layout(margin=dict(t=20, b=20, l=20, r=20), height=320)
    st.plotly_chart(fig_attack, use_container_width=True)

with c2:
    st.subheader("🎯 Threat Severity Breakdown")
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    sev_counts = df["Severity"].value_counts().reindex(sev_order, fill_value=0).reset_index()
    sev_counts.columns = ["Severity", "Count"]
    
    color_map = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#3b82f6",
        "INFO": "#64748b"
    }
    
    fig_sev = px.bar(
        sev_counts,
        x="Severity",
        y="Count",
        color="Severity",
        color_discrete_map=color_map,
        text="Count"
    )
    fig_sev.update_layout(margin=dict(t=20, b=20, l=20, r=20), height=320, showlegend=False)
    st.plotly_chart(fig_sev, use_container_width=True)

# Main Operational Tabs
tab_triage, tab_logs, tab_mitre, tab_config = st.tabs([
    "🤖 Automated Incident Triage & Response", 
    "🔍 Real-time Event Inspector", 
    "🎯 MITRE ATT&CK Matrix", 
    "⚙️ Engine Configuration"
])

# Tab 1: Incident Triage
with tab_triage:
    st.subheader("📋 Security Incident Triage & Containment Plan")
    triage_data = generate_offline_triage(df, log_type)
    
    if st.button("⚡ Execute AI Incident Deep-Dive Analysis", type="primary"):
        with st.spinner("Analyzing threat indicators, extracting IOCs, and drafting remediation playbook..."):
            if gemini_api_key.strip():
                ai_narrative = analyze_with_gemini(df, gemini_api_key.strip())
                st.markdown(ai_narrative)
            else:
                st.markdown(triage_data["summary"])
    else:
        st.markdown(triage_data["summary"])

    st.markdown("### 🛡️ Automated Containment Rules (Host & Firewall Defense)")
    st.code(triage_data["remediation_commands"], language="bash")

    # Export Report
    report_text = f"""# LOGSENTINEL AI - INCIDENT TRIAGE REPORT
Report Version: 1.2.4
Protocol: {log_type.upper()}
Total Ingested Events: {total_events}
Threat Incidents: {threat_count}

{triage_data['summary']}

## Automated Containment Script:
{triage_data['remediation_commands']}
"""
    col_dl1, col_dl2 = st.columns([1, 4])
    with col_dl1:
        st.download_button(
            label="📥 Export Triage Report (.md)",
            data=report_text,
            file_name=f"LogSentinel_Report_{log_type}.md",
            mime="text/markdown"
        )

# Tab 2: Event Inspector
with tab_logs:
    st.subheader("🔍 Event Inspector & Forensic Filter")
    
    f1, f2, f3 = st.columns([1, 1, 2])
    with f1:
        sev_filter = st.multiselect("Severity Filter:", options=df["Severity"].unique(), default=df["Severity"].unique())
    with f2:
        attack_filter = st.multiselect("Vector Filter:", options=df["Attack Type"].unique(), default=df["Attack Type"].unique())
    with f3:
        search_query = st.text_input("Search IOC / IP / Signature:", "")

    filtered_df = df[
        (df["Severity"].isin(sev_filter)) &
        (df["Attack Type"].isin(attack_filter))
    ]
    
    if search_query:
        filtered_df = filtered_df[filtered_df.apply(lambda row: search_query.lower() in row.astype(str).str.lower().values, axis=1)]

    st.caption(f"Displaying {len(filtered_df)} of {len(df)} records")
    display_cols = [c for c in filtered_df.columns if c != "Raw Log"]
    st.dataframe(filtered_df[display_cols], use_container_width=True)

# Tab 3: MITRE ATT&CK Matrix
with tab_mitre:
    st.subheader("🎯 MITRE ATT&CK Framework Enterprise Mapping")
    st.markdown("""
    All identified security anomalies are mapped against the **MITRE ATT&CK Enterprise Matrix** for standardized threat classification.
    """)
    
    mitre_data = [
        {"Technique ID": "T1190", "Technique Name": "Exploit Public-Facing Application", "Tactic": "Initial Access", "Example IOC": "SQL Injection pattern (' OR '1'='1)"},
        {"Technique ID": "T1059.007", "Technique Name": "Command & Scripting: JavaScript", "Tactic": "Execution", "Example IOC": "Reflected XSS (<script>alert(1)</script>)"},
        {"Technique ID": "T1083", "Technique Name": "File and Directory Discovery", "Tactic": "Discovery", "Example IOC": "Path Traversal (../../etc/passwd)"},
        {"Technique ID": "T1110.001", "Technique Name": "Brute Force: Password Guessing", "Tactic": "Credential Access", "Example IOC": "OpenSSH Repeated Failed Logins"},
        {"Technique ID": "T1595.002", "Technique Name": "Active Scanning: Vulnerability Scanning", "Tactic": "Reconnaissance", "Example IOC": "Nikto / sqlmap User-Agent signatures"}
    ]
    st.table(pd.DataFrame(mitre_data))

# Tab 4: Engine Configuration
with tab_config:
    st.subheader("⚙️ Active Engine Configuration (config.yaml)")
    st.json(config)

st.markdown("---")
st.caption("🛡️ LogSentinel AI Enterprise v1.2.4 | Automated SOC Incident Response Utility | Open-Source Security Tool")
