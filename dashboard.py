import pandas as pd
import streamlit as st

from src.analyzer.detection_engine import run_all_detections
from src.analyzer.event_parser import load_events

st.set_page_config(page_title="Windows SOC Monitoring Lab", layout="wide")
st.title("Windows SOC Monitoring Lab")
st.caption("Detection results from Windows Security logon events")

source = st.sidebar.text_input("Events CSV", "sample_logs/windows_security_sample.csv")

try:
    events = load_events(source)
except Exception as error:
    st.error(f"Could not load events: {error}")
    st.stop()

alerts = run_all_detections(events)

if alerts.empty:
    st.success(f"{len(events)} events processed. No alerts were generated.")
    st.stop()

severities = st.sidebar.multiselect(
    "Severity", ["HIGH", "MEDIUM"], default=["HIGH", "MEDIUM"]
)
rules = st.sidebar.multiselect(
    "Rule", sorted(alerts["rule"].unique()), default=sorted(alerts["rule"].unique())
)

filtered = alerts[alerts["severity"].isin(severities) & alerts["rule"].isin(rules)]
filtered = filtered.reset_index(drop=True)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Events processed", len(events))
col2.metric("Alerts", len(alerts))
col3.metric("HIGH", int((alerts["severity"] == "HIGH").sum()))
col4.metric("MEDIUM", int((alerts["severity"] == "MEDIUM").sum()))

st.subheader("Alerts by rule")
st.bar_chart(alerts["rule"].value_counts())

st.subheader("Alert table")
st.dataframe(filtered, use_container_width=True)

csv_data = filtered.to_csv(index=False)

st.download_button(
    label="Download filtered alerts (CSV)",
    data=csv_data,
    file_name="filtered_alerts.csv",
    mime="text/csv",
)

st.subheader("Alert investigation")
if filtered.empty:
    st.info("No alerts match the current filters.")
else:
    choice = st.selectbox(
        "Select an alert",
        range(len(filtered)),
        format_func=lambda i: f"{filtered.loc[i, 'rule']} | {filtered.loc[i, 'username']} | {filtered.loc[i, 'timestamp']}",
    )
    selected = filtered.loc[choice]
    st.write(f"**Rule:** {selected['rule']}  |  **Severity:** {selected['severity']}")
    st.write(f"**Details:** {selected['details']}")
    st.write(f"**Source IP:** {selected['source_ip']}  |  **Computer:** {selected['computer']}")

    related = events[events["source_ip"] == selected["source_ip"]]
    st.write(f"Events from the same source IP ({len(related)}):")
    st.dataframe(related, use_container_width=True)