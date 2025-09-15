import streamlit as st #frontend framework
import pandas as pd    #for data manipulation, here we converted parsed log into dataframe
import altair as alt   #for charts and all
from parser import parse_logs
from detect_log import detect_threats
from alert_gen import generate_alerts

st.set_page_config(
    page_title="GenAI Cyber Threat Analyzer",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ---------------- Error-safe parsing ----------------
def safe_parse(file):
    try:
        return parse_logs(file)
    except Exception as e:
        st.error(f"❌ Error while parsing logs: {str(e)}")
        return None

# ---------------- Title ----------------
st.title("🛡️ GenAI Cyber Threat Analyzer")
st.markdown("Upload system/network logs to **detect anomalies, generate alerts, and visualize cyber threats** in real-time.")

# ---------------- Upload Section ----------------
uploaded_file = st.file_uploader("📂 Upload Log File", type=["log", "txt"])

if not uploaded_file:
    st.warning("⚠️ Please upload a `.log` or `.txt` file to begin analysis.")
else:
    logs = safe_parse(uploaded_file)           #parses into structure logs

    if not logs:
        st.stop()
    else:
        df = pd.DataFrame(logs)

        # ------------------- THREAT CLASSIFICATION -------------------
        suspicious_logs = detect_threats(logs)

        def classify_threat(message):
            msg = message.lower()
            if "malware" in msg:
                return "🔴 High (Malware)"
            elif "unauthorized" in msg:
                return "🟠 Medium (Unauthorized Access)"
            elif "failed login" in msg:
                return "🟡 Low (Failed Login)"
            else:
                return "✅ Informational"

        df["Severity"] = df["message"].apply(classify_threat)

        # ------------------- SUMMARY DASHBOARD -------------------
        st.subheader("📊 Summary Dashboard")
        total_logs = len(df)
        total_threats = len([l for l in df["Severity"] if "✅" not in l])

        st.info(f"**{total_threats} threats detected out of {total_logs} total logs uploaded.**")

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("📊 Total Logs", total_logs)
        col2.metric("🔑 Failed Logins", (df["Severity"] == "🟡 Low (Failed Login)").sum())
        col3.metric("🦠 Malware Detections", (df["Severity"] == "🔴 High (Malware)").sum())
        col4.metric("🚨 Unauthorized Access", (df["Severity"] == "🟠 Medium (Unauthorized Access)").sum())

        # ------------------- VISUALIZATIONS -------------------
        st.subheader("📊 Threat Visualizations")

        tab1, tab2, tab3 = st.tabs(["📈 Failed Logins", "🦠 Malware Trends", "🌐 IP Analysis"])

        with tab1:
            failed_df = df[df["Severity"] == "🟡 Low (Failed Login)"]
            if not failed_df.empty:
                chart = alt.Chart(failed_df).mark_bar(color="red").encode(
                    x="timestamp:T",
                    y="count()",
                    tooltip=["timestamp", "message"]
                ).properties(title="Failed Login Attempts Over Time")
                st.altair_chart(chart, use_container_width=True)
            else:
                st.info("No failed login attempts detected.")

        with tab2:
            malware_df = df[df["Severity"] == "🔴 High (Malware)"]
            if not malware_df.empty:
                chart = alt.Chart(malware_df).mark_line(point=True, color="orange").encode(
                    x="timestamp:T",
                    y="count()",
                    tooltip=["timestamp", "message"]
                ).properties(title="Malware Detections Over Time")
                st.altair_chart(chart, use_container_width=True)
            else:
                st.info("No malware detected.")

        with tab3:
            ip_logs = [l for l in logs if "ip" in l["message"].lower()]
            if ip_logs:
                ip_df = pd.DataFrame(ip_logs)
                ip_df["ip"] = ip_df["message"].str.extract(r"(\d+\.\d+\.\d+\.\d+)")
                chart = alt.Chart(ip_df).mark_bar(color="blue").encode(
                    x="ip:N",
                    y="count()",
                    tooltip=["ip", "message"]
                ).properties(title="Events per IP Address")
                st.altair_chart(chart, use_container_width=True)
            else:
                st.info("No IP-related events detected.")

        # ------------------- ALERTS -------------------
        st.subheader("🚨 Generated Threat Alerts")
        if suspicious_logs:
            alerts = generate_alerts(suspicious_logs)
            for alert in alerts:
                # Highlight alerts with severity
                severity = classify_threat(alert)
                if "High" in severity:
                    st.error(f"{severity} → {alert}")
                elif "Medium" in severity:
                    st.warning(f"{severity} → {alert}")
                elif "Low" in severity:
                    st.info(f"{severity} → {alert}")
                else:
                    st.success(alert)
        else:
            st.success("✅ No suspicious activity detected.")
