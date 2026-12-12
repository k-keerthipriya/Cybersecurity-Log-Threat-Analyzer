import streamlit as st
import pandas as pd
import plotly.express as px
import re
from io import StringIO

st.set_page_config(
    page_title="Cybersecurity Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Cybersecurity Log Analyzer")
st.write("Analyze authentication logs and identify suspicious login activity.")

st.sidebar.header("Security Settings")
threshold = st.sidebar.slider(
    "Failed login threshold",
    min_value=2,
    max_value=20,
    value=5
)

st.info("Upload a server authentication log file (.txt or .log) to begin.")

uploaded_file = st.file_uploader(
    "Upload authentication logs",
    type=["txt", "log"]
)

def analyze_logs(content):
    records = []

    for line in content.splitlines():
        ip_match = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', line)

        if not ip_match:
            continue

        ip = ip_match.group(1)
        lower_line = line.lower()

        if any(word in lower_line for word in [
            "failed", "failure", "invalid", "authentication error"
        ]):
            status = "Failed"
        elif any(word in lower_line for word in [
            "accepted", "successful", "success"
        ]):
            status = "Successful"
        else:
            status = "Other"

        records.append({
            "IP Address": ip,
            "Status": status,
            "Log Entry": line
        })

    return pd.DataFrame(records)


if uploaded_file:
    content = uploaded_file.getvalue().decode("utf-8", errors="replace")
    df = analyze_logs(content)

    if df.empty:
        st.warning("No recognizable IP addresses were found in the uploaded logs.")
    else:
        failed = df[df["Status"] == "Failed"]
        successful = df[df["Status"] == "Successful"]

        failed_counts = failed["IP Address"].value_counts()
        suspicious_ips = failed_counts[failed_counts >= threshold]

        st.subheader("Security Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Log Entries", len(df))
        col2.metric("Failed Logins", len(failed))
        col3.metric("Successful Logins", len(successful))
        col4.metric("Suspicious IPs", len(suspicious_ips))

        st.divider()

        st.subheader("🚨 Suspicious IP Addresses")

        if suspicious_ips.empty:
            st.success("No IP addresses crossed the selected failure threshold.")
        else:
            alert_df = suspicious_ips.rename(
                "Failed Attempts"
            ).reset_index()
            alert_df.columns = ["IP Address", "Failed Attempts"]

            st.warning("Potential brute-force activity detected.")
            st.dataframe(alert_df, use_container_width=True)

        st.subheader("Failed Login Attempts by IP")

        if not failed.empty:
            chart_data = (
                failed["IP Address"]
                .value_counts()
                .reset_index()
            )
            chart_data.columns = ["IP Address", "Failed Attempts"]

            fig = px.bar(
                chart_data,
                x="IP Address",
                y="Failed Attempts",
                color="Failed Attempts",
                title="Failed Login Distribution"
            )
            st.plotly_chart(fig, use_container_width=True)

        st.subheader("Login Activity")
        activity = df["Status"].value_counts().reset_index()
        activity.columns = ["Status", "Count"]

        fig2 = px.pie(
            activity,
            names="Status",
            values="Count",
            title="Authentication Status Distribution"
        )
        st.plotly_chart(fig2, use_container_width=True)

        st.subheader("Log Details")
        st.dataframe(df, use_container_width=True)

        report = (
            "CYBERSECURITY LOG ANALYSIS REPORT\n"
            "=================================\n\n"
            f"Total Log Entries: {len(df)}\n"
            f"Failed Logins: {len(failed)}\n"
            f"Successful Logins: {len(successful)}\n"
            f"Suspicious IP Addresses: {len(suspicious_ips)}\n\n"
            "SUSPICIOUS IP DETAILS\n"
            "---------------------\n"
            + (
                suspicious_ips.to_string()
                if not suspicious_ips.empty
                else "No suspicious IPs detected."
            )
        )

        st.download_button(
            "📥 Download Security Report",
            data=report,
            file_name="security_report.txt",
            mime="text/plain"
        )

else:
    st.subheader("Project Features")
    st.write("""
    - Authentication log analysis
    - Failed login detection
    - Suspicious IP identification
    - Potential brute-force alerts
    - Interactive security dashboards
    - Downloadable security reports
    """)
