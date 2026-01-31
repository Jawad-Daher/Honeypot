import streamlit as st
import pandas as pd
import json
import plotly.express as px  # Added for Pie Charts
from collections import Counter

# Set Page Config
st.set_page_config(page_title="SSH Honeypot SOC Dashboard", layout="wide")

# =========================
# CONFIG & CONSTANTS
# =========================
LOG_FILE = "ssh_honeypot.json"
RECON_COMMANDS = ["uname", "whoami", "id", "pwd", "ls", "cat /etc/passwd"]
LATERAL_COMMANDS = ["ssh", "scp", "wget", "curl", "nc"]

def load_and_analyze():
    data = []
    attacking_ips = Counter()
    usernames = Counter()
    passwords = Counter()
    commands_ctr = Counter()

     # Risk counters 
    recon_hits = 0
    lateral_hits = 0
    total_risk_score = 0
    
    try:
        with open(LOG_FILE, "r") as f:
            for line in f:
                entry = json.loads(line.strip())
                data.append(entry)
                
                ip = entry.get("ip")
                user = entry.get("username")
                pwd = entry.get("password")
                cmds = entry.get("commands", [])
                
                attacking_ips[ip] += 1
                usernames[user] += 1
                passwords[pwd] += 1
                
                session_recon = 0
                session_lateral = 0
                for cmd in cmds:
                    commands_ctr[cmd] += 1
                    if any(r in cmd for r in RECON_COMMANDS): session_recon += 1
                    if any(l in cmd for l in LATERAL_COMMANDS): session_lateral += 1
                
                recon_hits += session_recon
                lateral_hits += session_lateral
                total_risk_score += (session_recon * 2) + (session_lateral * 5) + len(cmds)

        return {
            "df": pd.DataFrame(data),
            "ips": attacking_ips,
            "users": usernames,
            "pwds": passwords,
            "cmds": commands_ctr,
            "recon": recon_hits,
            "lateral": lateral_hits,
            "risk": total_risk_score
        }
    except FileNotFoundError:
        st.error(f"Error: {LOG_FILE} not found.")
        return None

# =========================
# GUI LAYOUT
# =========================
st.title("🛡️ SSH Honeypot SOC Analytics")
st.markdown("Real-time visualization of honeypot intrusion attempts.")

results = load_and_analyze()

if results:
    df = results["df"]
    total_sessions = len(df)
    successful = len(df[df['commands'].map(lambda d: len(d) > 0)])
    failed = total_sessions - successful

    # --- 1. Top Metrics ---
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Sessions", total_sessions)
    col2.metric("Successful Logins", successful)
    col3.metric("Failed Attempts", failed)
    avg_risk = results["risk"] / total_sessions if total_sessions > 0 else 0
    col4.metric("Avg Risk Score", f"{avg_risk:.2f}")

    st.divider()

    # --- 2. Pie Charts Section ---
    c1, c2 = st.columns(2)

    with c1:
        st.subheader("Top Attacking IPs Distribution")
        ip_df = pd.DataFrame(results["ips"].most_common(10), columns=["IP", "Count"])
        # Create Plotly Pie Chart
        fig_ip = px.pie(ip_df, values='Count', names='IP', hole=0.3,
                        color_discrete_sequence=px.colors.sequential.RdBu)
        st.plotly_chart(fig_ip, use_container_width=True)

    with c2:
        st.subheader("Login Success vs Failure")
        source_data = pd.DataFrame({
            "Status": ["Successful", "Failed"],
            "Count": [successful, failed]
        })
        # Create Plotly Pie Chart
        fig_status = px.pie(source_data, values='Count', names='Status', 
                            color='Status',
                            color_discrete_map={'Successful':'#2ecc71', 'Failed':'#e74c3c'})
        st.plotly_chart(fig_status, use_container_width=True)

    # --- 3. Tables Section ---
    st.divider()
    t1, t2, t3 = st.columns(3)

    with t1:
        st.subheader("Top Usernames")
        st.dataframe(pd.DataFrame(results["users"].most_common(10), columns=["User", "Hits"]), hide_index=True)

    with t2:
        st.subheader("Top Passwords")
        st.dataframe(pd.DataFrame(results["pwds"].most_common(10), columns=["Password", "Hits"]), hide_index=True)

    with t3:
        st.subheader("Top Commands")
        st.dataframe(pd.DataFrame(results["cmds"].most_common(10), columns=["Command", "Execs"]), hide_index=True)

    # --- 4. Search Section ---
    st.divider()
    st.subheader("🔍 Search Logs")
    search = st.text_input("Filter by IP or Username")
    if search:
        filtered_df = df[(df['ip'].str.contains(search, case=False)) | (df['username'].str.contains(search, case=False))]
        st.dataframe(filtered_df, use_container_width=True)
    else:
        st.dataframe(df.head(20), use_container_width=True)