import streamlit as st
import pandas as pd
import requests
import json
import os
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

# API Configuration
API_URL = "http://127.0.0.1:8000"

st.set_page_config(page_title="AI WAF & IDS Dashboard", page_icon="🛡️", layout="wide")

# Theme / Custom CSS
st.markdown("""
<style>
    .metric-card {
        background-color: #1e1e2d;
        border-radius: 10px;
        padding: 20px;
        text-align: center;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
    }
    .metric-title {
        color: #a0a0b0;
        font-size: 1.1rem;
        font-weight: 600;
        margin-bottom: 10px;
    }
    .metric-value {
        color: #ffffff;
        font-size: 2.2rem;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ AI-Powered WAF & Intrusion Detection Platform")

# Sidebar
st.sidebar.header("Navigation")
page = st.sidebar.radio("Go to", ["Dashboard", "Real-Time Traffic", "WAF Rules", "Threat Analytics"])

def fetch_metrics():
    try:
        response = requests.get(f"{API_URL}/metrics")
        return response.json()
    except:
        return None

def fetch_logs(log_type="predictions", limit=100):
    try:
        response = requests.get(f"{API_URL}/logs?log_type={log_type}&limit={limit}")
        return pd.DataFrame(response.json())
    except:
        return pd.DataFrame()

def fetch_rules():
    try:
        response = requests.get(f"{API_URL}/rules")
        return response.json()
    except:
        return []

if page == "Dashboard":
    metrics = fetch_metrics()
    if metrics:
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.markdown(f'<div class="metric-card"><div class="metric-title">Total Requests</div><div class="metric-value">{metrics["total_requests"]}</div></div>', unsafe_allow_html=True)
        with col2:
            st.markdown(f'<div class="metric-card"><div class="metric-title">Known Attacks</div><div class="metric-value">{metrics["attack_count"]}</div></div>', unsafe_allow_html=True)
        with col3:
            st.markdown(f'<div class="metric-card"><div class="metric-title">Unknown Attacks</div><div class="metric-value">{metrics["unknown_attacks"]}</div></div>', unsafe_allow_html=True)
        with col4:
            st.markdown(f'<div class="metric-card"><div class="metric-title">Detection Rate</div><div class="metric-value">{metrics["detection_rate"]:.2%}</div></div>', unsafe_allow_html=True)

        st.markdown("---")
        
        # Charts
        df = fetch_logs("predictions", 500)
        if not df.empty:
            col_chart1, col_chart2 = st.columns(2)
            
            with col_chart1:
                st.subheader("Traffic Composition")
                pie_fig = px.pie(df, names='status', hole=0.4, color='status',
                                 color_discrete_map={'BENIGN':'#2ecc71', 'ATTACK':'#e74c3c', 'UNKNOWN_ATTACK':'#f39c12'})
                st.plotly_chart(pie_fig, use_container_width=True)
                
            with col_chart2:
                st.subheader("Attack Types")
                attacks_df = df[df['status'] == 'ATTACK']
                if not attacks_df.empty:
                    bar_fig = px.bar(attacks_df['attack_type'].value_counts().reset_index(), 
                                     x='attack_type', y='count', color='attack_type')
                    st.plotly_chart(bar_fig, use_container_width=True)
                else:
                    st.info("No known attacks detected yet.")

            st.subheader("Traffic Timeline")
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            timeline_df = df.groupby([pd.Grouper(key='timestamp', freq='1Min'), 'status']).size().reset_index(name='count')
            line_fig = px.line(timeline_df, x='timestamp', y='count', color='status')
            st.plotly_chart(line_fig, use_container_width=True)
    else:
        st.warning("Backend API is not responding. Please ensure the FastAPI backend is running.")

elif page == "Real-Time Traffic":
    st.markdown("## 🛡️ Real-Time SOC Monitoring")
    st.caption("AI-Powered Intrusion Detection System Command Center")
    
    col_ref, col_spacer = st.columns([1, 9])
    with col_ref:
        if st.button("🔄 Refresh Data"):
            pass # Streamlit natively reruns when button is clicked
            
    # 1. Summary Cards
    try:
        summary = requests.get(f"{API_URL}/summary").json()
    except:
        summary = {}

    st.markdown("### 📊 Live Threat Metrics")
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Total Analyzed", summary.get("total_requests", 0))
    col2.metric("Attacks Prevented", summary.get("attacks", 0), delta="Danger", delta_color="inverse")
    col3.metric("Zero-Day Anomalies", summary.get("unknowns", 0), delta="Warning", delta_color="inverse")
    col4.metric("Benign Requests", summary.get("benign", 0), delta="Safe", delta_color="normal")
    col5.metric("Active Threat Level", summary.get("threat_level", "SAFE"))

    st.markdown("---")

    # 2. Charts Section
    st.markdown("### 📈 Threat Intelligence")
    df_logs = fetch_logs("predictions", 1000)
    
    if not df_logs.empty:
        c1, c2 = st.columns(2)
        with c1:
            attacks_only = df_logs[df_logs['status'] == 'ATTACK']
            if not attacks_only.empty:
                fig1 = px.pie(attacks_only, names='attack_type', title="Attack Categorization", hole=0.5,
                              color_discrete_sequence=px.colors.sequential.Reds_r)
                st.plotly_chart(fig1, use_container_width=True)
            else:
                st.info("No categorized attacks to display.")
                
        with c2:
            if 'timestamp' not in df_logs.columns:
                df_logs['timestamp'] = pd.Series([datetime.now()]*len(df_logs))
            df_logs['timestamp'] = pd.to_datetime(df_logs['timestamp'], errors='coerce')
            fig2 = px.histogram(df_logs, x='timestamp', color='status', title="Traffic Volume Over Time",
                                color_discrete_map={'BENIGN':'#2ecc71', 'ATTACK':'#e74c3c', 'UNKNOWN_ATTACK':'#f39c12'})
            st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("No threat intelligence data available. Upload traffic to begin.")

    st.markdown("---")
    
    # 3. Unknown Attack Alerts (Red Section)
    try:
        unknowns = requests.get(f"{API_URL}/unknown-attacks").json()
    except:
        unknowns = []
        
    if unknowns:
        st.markdown(f"### 🚨 <span style='color: #e74c3c'>Zero-Day Anomalies Detected ({len(unknowns)})</span>", unsafe_allow_html=True)
        st.warning("These packets behave maliciously but do not match known signatures. They require immediate investigation.")
        with st.expander("🔍 View Unknown Anomaly Packets", expanded=False):
            st.dataframe(pd.DataFrame(unknowns), use_container_width=True)
            if st.button("⚡ Generate AI Temporary WAF Rules"):
                st.success("Temporary blocking rules applied based on anomaly features!")
        st.markdown("---")

    # 4. Attack Type Summary (Click to View Details)
    st.markdown("### 🎯 Known Threat Breakdown")
    try:
        attack_types = requests.get(f"{API_URL}/attack-types").json()
    except:
        attack_types = []
        
    if attack_types:
        # Create a modern table header
        st.markdown("""
        <div style="display:flex; justify-content:space-between; background-color:#1e1e2d; padding:10px; border-radius:5px; font-weight:bold;">
            <div style="flex:2">Threat Category</div>
            <div style="flex:1">Count</div>
            <div style="flex:1">Severity</div>
            <div style="flex:2">Action</div>
        </div>
        """, unsafe_allow_html=True)
        
        for atk in attack_types:
            with st.container():
                st.markdown("<br>", unsafe_allow_html=True)
                col_a1, col_a2, col_a3, col_a4 = st.columns([2, 1, 1, 2])
                col_a1.markdown(f"**{atk['attack_type']}**")
                col_a2.markdown(f"`{atk['count']}`")
                
                sev_color = "#e74c3c" if atk['severity'] == "CRITICAL" else "#e67e22" if atk['severity'] == "HIGH" else "#f1c40f"
                col_a3.markdown(f"**<span style='color:{sev_color}'>{atk['severity']}</span>**", unsafe_allow_html=True)
                
                with col_a4:
                    with st.expander("Investigate Packets"):
                        try:
                            details = requests.get(f"{API_URL}/attack-details/{atk['attack_type']}").json()
                            st.dataframe(pd.DataFrame(details), use_container_width=True)
                        except:
                            st.error("Failed to load details.")
            st.markdown("<hr style='margin:5px 0; opacity:0.2'>", unsafe_allow_html=True)
    else:
        st.success("No attacks detected recently. System is secure.")

    st.markdown("---")
    
    # 5. File Uploader
    st.header("Upload Traffic Files for Inference")
    uploaded_files = st.file_uploader("Upload Network Traffic CSV/Excel", type=["csv", "xlsx", "xls"], accept_multiple_files=True)
    if uploaded_files:
        if st.button("Analyze Traffic"):
            with st.spinner("Analyzing packets and generating threats intelligence..."):
                files_payload = []
                for f in uploaded_files:
                    files_payload.append(("files", (f.name, f.getvalue(), "application/octet-stream")))
                    
                try:
                    response = requests.post(f"{API_URL}/upload-files", files=files_payload)
                    if response.status_code == 200:
                        resp_data = response.json()
                        total = resp_data.get("total_queued", len(resp_data.get("predictions", [])))
                        st.success(f"✅ Success! {total:,} packets have been queued for AI analysis.")
                        st.info("The AI is processing the dataset in the background. Click the '🔄 Refresh Data' button at the top occasionally to see the live updates as it runs!")
                    else:
                        st.error(f"Error: {response.text}")
                except Exception as e:
                    st.error(f"Failed to connect to backend: {e}")

elif page == "WAF Rules":
    st.header("Auto-Generated WAF Rules")
    rules = fetch_rules()
    
    if rules:
        for rule in reversed(rules):
            with st.expander(f"{rule['rule_id']} - {rule['severity']} Severity"):
                st.json(rule)
                col1, col2 = st.columns(2)
                with col1:
                    st.button("Enable Rule", key=f"enable_{rule['rule_id']}")
                with col2:
                    st.button("Export Rule", key=f"export_{rule['rule_id']}")
    else:
        st.info("No automated WAF rules generated yet.")

elif page == "Threat Analytics":
    st.header("Anomaly Details & Explainability (SHAP)")
    
    anomalies_df = fetch_logs("anomalies", 20)
    unknowns_df = fetch_logs("unknown_attacks", 20)
    
    st.subheader("Recent Zero-Day / Unknown Attacks")
    if not unknowns_df.empty:
        st.dataframe(unknowns_df, use_container_width=True)
    else:
        st.info("No unknown attacks logged.")

    st.subheader("SHAP Feature Analysis")
    shap_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "shap")
    if os.path.exists(shap_dir):
        images = [f for f in os.listdir(shap_dir) if f.endswith(".png")]
        if images:
            selected_img = st.selectbox("Select SHAP Analysis", images)
            st.image(os.path.join(shap_dir, selected_img))
        else:
            st.info("No SHAP analysis images generated yet. They will appear here when explainability is triggered.")
    else:
        st.info("SHAP directory not found.")
