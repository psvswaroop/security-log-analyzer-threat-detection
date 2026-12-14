
import json
from pathlib import Path

import pandas as pd
import streamlit as st

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
JSON_FILE = BASE_DIR / "reports" / "security_report.json"
CSV_FILE = BASE_DIR / "reports" / "security_alerts.csv"

# Page configuration
st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom styling
st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }
    [data-testid="stMetric"] {
        background-color: #19232f;
        padding: 18px;
        border-radius: 10px;
        border: 1px solid #293849;
    }
    .main-title {
        font-size: 32px;
        font-weight: 700;
        color: #55c2ff;
    }
    .subtitle {
        color: #aab7c4;
        font-size: 15px;
    }
</style>
""", unsafe_allow_html=True)


@st.cache_data
def load_report():
    with open(JSON_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


@st.cache_data
def load_alerts():
    if CSV_FILE.exists():
        return pd.read_csv(CSV_FILE)
    return pd.DataFrame()


# Sidebar
st.sidebar.title("🛡️ Security Analyzer")
st.sidebar.caption("Security Monitoring Dashboard")
st.sidebar.divider()

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Alerts & Analysis", "Reports"]
)

if st.sidebar.button("🔄 Refresh Data"):
    load_report.clear()
    load_alerts.clear()
    st.rerun()

st.sidebar.divider()
st.sidebar.caption("Project: Security Log Analyzer")
st.sidebar.caption("Environment: Kali Linux")

# Load data
try:
    report = load_report()
except FileNotFoundError:
    st.error("Security report not found. Run the log analyzer first.")
    st.stop()
except json.JSONDecodeError:
    st.error("The JSON report is invalid. Regenerate the report.")
    st.stop()

real = report.get("real_system_log_analysis", {})
synthetic = report.get("synthetic_test_log_analysis", {})
alerts = synthetic.get("alerts", [])

# Header
st.markdown(
    '<div class="main-title">🛡️ Security Log Analyzer</div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div class="subtitle">Security event analysis and threat detection dashboard</div>',
    unsafe_allow_html=True
)
st.write("")

if page == "Overview":

    st.subheader("Security Overview")

    st.info(
        "This dashboard presents local system log analysis separately "
        "from synthetic test data. Synthetic alerts are not evidence "
        "of a real security incident."
    )

    # Real system metrics
    st.markdown("### Real System Log Analysis")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Log Records", real.get("total_log_lines", 0))
    col2.metric("Password Failures", real.get("password_failures", 0))
    col3.metric("PAM Failures", real.get("pam_failures", 0))
    col4.metric(
        "Explicit Sudo Failed Attempts",
        real.get("explicit_sudo_failed_attempts", 0)
    )

    st.caption(real.get("note", ""))

    st.divider()

    # Synthetic test metrics
    st.markdown("### Synthetic SSH Test Analysis")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Test Log Records",
        synthetic.get("total_test_log_lines", 0)
    )
    col2.metric(
        "Unique Source IPs",
        synthetic.get("unique_source_ips", 0)
    )
    col3.metric("Generated Alerts", len(alerts))

    st.warning(
        synthetic.get(
            "note",
            "These results are from synthetic test data."
        )
    )

    if alerts:
        st.markdown("### Alert Summary")

        alert_df = pd.DataFrame(alerts)
        st.dataframe(alert_df, use_container_width=True)

        severity_counts = (
            alert_df["severity"].value_counts()
            if "severity" in alert_df.columns
            else pd.Series(dtype=int)
        )

        if not severity_counts.empty:
            st.markdown("### Alert Severity Distribution")
            st.bar_chart(severity_counts)

    else:
        st.success("No alerts were generated from the synthetic test data.")

    st.divider()
    st.caption(f"Report generated at: {report.get('generated_at', 'Unknown')}")

elif page == "Alerts & Analysis":

    st.subheader("🚨 Alerts & Analysis")

    st.markdown("### Synthetic Test Alerts")

    if alerts:
        alert_df = pd.DataFrame(alerts)

        for alert in alerts:
            severity = alert.get("severity", "UNKNOWN")

            if severity == "HIGH":
                st.error(f"🔴 {severity} - {alert.get('message', 'Alert')}")
            elif severity == "MEDIUM":
                st.warning(f"🟠 {severity} - {alert.get('message', 'Alert')}")
            else:
                st.info(f"ℹ️ {severity} - {alert.get('message', 'Alert')}")

            col1, col2 = st.columns(2)
            col1.metric("Source IP", alert.get("source_ip", "Unknown"))
            col2.metric("Failed Attempts", alert.get("failed_attempts", 0))

        st.markdown("### Complete Alert Table")
        st.dataframe(alert_df, use_container_width=True)

    else:
        st.success("No synthetic test alerts are currently available.")

    st.divider()

    st.markdown("### Real System Log Findings")
    st.write(f"Total records: {real.get('total_log_lines', 0)}")
    st.write(f"Password failures: {real.get('password_failures', 0)}")
    st.write(f"PAM failures: {real.get('pam_failures', 0)}")
    st.write(
        "Explicit sudo failed attempts: "
        f"{real.get('explicit_sudo_failed_attempts', 0)}"
    )

    st.caption(
        "Note: Log records can describe overlapping events. "
        "These counts should not be added together as unique incidents."
    )

elif page == "Reports":

    st.subheader("📁 Security Reports")

    st.write("Download the generated security analysis reports.")

    st.markdown("### JSON Security Report")

    if JSON_FILE.exists():
        with open(JSON_FILE, "rb") as file:
            st.download_button(
                label="⬇️ Download JSON Report",
                data=file.read(),
                file_name="security_report.json",
                mime="application/json"
            )

    st.markdown("### CSV Security Alerts")

    if CSV_FILE.exists():
        csv_df = load_alerts()

        with open(CSV_FILE, "rb") as file:
            st.download_button(
                label="⬇️ Download CSV Report",
                data=file.read(),
                file_name="security_alerts.csv",
                mime="text/csv"
            )

        st.markdown("#### CSV Preview")
        st.dataframe(csv_df, use_container_width=True)

    else:
        st.warning("CSV report not found.")

    st.divider()
    st.markdown("### Report Information")
    st.write(f"Project: {report.get('project', 'Unknown')}")
    st.write(f"Generated at: {report.get('generated_at', 'Unknown')}")

st.divider()
st.caption("Security Log Analyzer & Threat Detection Dashboard | Built with Python and Streamlit")
