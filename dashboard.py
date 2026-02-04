import streamlit as st

st.set_page_config(page_title="NIDS Dashboard", layout="wide")

st.title("🛡️ Network Intrusion Detection System Dashboard")

st.subheader("📡 System Status")
st.success("IDS Running and Monitoring Traffic")

st.subheader("🚨 Alerts Log")

def read_alerts():
    try:
        with open("alerts.log", "r") as file:
            return file.readlines()
    except:
        return ["No alerts yet."]

alerts = read_alerts()

for alert in reversed(alerts[-10:]):
    st.error(alert.strip())

st.subheader("⛔ Blacklisted IPs")

def read_blacklist():
    try:
        with open("alerts.log", "r") as file:
            ips = set()
            for line in file:
                ip = line.strip().split()[-1]
                ips.add(ip)
            return list(ips)
    except:
        return []

blacklist = read_blacklist()

for ip in blacklist:
    st.warning(ip)

st.caption("Live Security Monitoring System")
