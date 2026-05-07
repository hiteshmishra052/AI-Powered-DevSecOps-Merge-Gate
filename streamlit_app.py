import streamlit as st
import requests
import pandas as pd
import json
import zipfile
import io
from bs4 import BeautifulSoup

# --- CONFIGURATION ---
API_URL = "http://localhost:8001/analyze"
st.set_page_config(page_title="Enterprise DevSecOps Merge Gate", page_icon="🛡️", layout="wide")

# --- HELPER FUNCTIONS ---
def process_zip(zip_uploaded):
    try:
        with zipfile.ZipFile(io.BytesIO(zip_uploaded.getvalue())) as z:
            file_map = {"sonar": None, "sbom": None, "zap": None, "all_files": []}
            for name in z.namelist():
                if "__MACOSX" in name or name.endswith("/"): continue
                lower_name = name.lower()
                file_map["all_files"].append(name)
                
                # Robust Identification logic
                if ("sonar" in lower_name or "issues" in lower_name) and lower_name.endswith((".xlsx", ".xls")):
                    file_map["sonar"] = (name, z.read(name), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
                elif ("sbom" in lower_name or "vulnerability" in lower_name or "dep" in lower_name) and lower_name.endswith((".xlsx", ".xls")):
                    file_map["sbom"] = (name, z.read(name), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
                elif ("zap" in lower_name or "security" in lower_name or "report" in lower_name) and lower_name.endswith(".html"):
                    if not file_map["zap"]: # Avoid overwriting if multiple HTMLs
                        file_map["zap"] = (name, z.read(name), "text/html")
            return file_map
    except Exception as e:
        st.error(f"Failed to process ZIP: {str(e)}")
        return None

# --- CUSTOM CSS ---
st.markdown("""
<style>
    .main {
        background-color: #0f172a;
        color: #f8fafc;
    }
    .stMetric {
        background-color: #1e293b;
        padding: 15px;
        border-radius: 10px;
        border: 1px solid #334155;
        color: white !important;
    }
    .stMetric label {
        color: #94a3b8 !important;
    }
    .stMetric [data-testid="stMetricValue"] {
        color: white !important;
    }
    .stAlert {
        border-radius: 10px;
    }
    .title-text {
        font-size: 40px;
        font-weight: 800;
        background: linear-gradient(90deg, #6366f1, #a855f7);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 20px;
    }
    .section-header {
        color: #6366f1;
        font-size: 24px;
        font-weight: 600;
        margin-top: 30px;
        margin-bottom: 15px;
        border-bottom: 2px solid #334155;
        padding-bottom: 5px;
    }
</style>
""", unsafe_allow_html=True)

# --- HEADER ---
st.markdown('<div class="title-text">🛡️ DevSecOps Merge Gate</div>', unsafe_allow_html=True)
st.markdown("Automated Security Analysis & AI-Driven Merge Advisory")

# --- SIDEBAR: UPLOADS ---
with st.sidebar:
    st.header("📤 Upload Scans")
    zip_file = st.file_uploader("Upload your file here", type=["zip"])
    
    if zip_file:
        files_found = process_zip(zip_file)
        if files_found:
            st.success(f"ZIP extracted ({len(files_found['all_files'])} files)")
            
            # Show detection status
            if files_found["sonar"]: st.checkbox("Sonar Detected", value=True, disabled=True)
            else: st.warning("Sonar Report Missing (Looking for 'sonar' or 'issues')")
            
            if files_found["sbom"]: st.checkbox("SBOM Detected", value=True, disabled=True)
            else: st.warning("SBOM Report Missing (Looking for 'sbom' or 'vulnerability')")
            
            if files_found["zap"]: st.checkbox("ZAP Detected", value=True, disabled=True)
            else: st.warning("ZAP Report Missing (Looking for 'zap' or 'security')")
            
            # Debug info
            with st.expander("📦 View ZIP Contents (Debug)"):
                for f in files_found["all_files"]:
                    st.text(f"📄 {f}")
        
    analyze_btn = st.button("🚀 Run AI Analysis", use_container_width=True, type="primary")

# --- MAIN CONTENT ---
if analyze_btn:
    if not zip_file:
        st.error("Please upload a ZIP file containing the reports.")
    elif not files_found:
        st.error("Could not process the ZIP file.")
    else:
        if not (files_found["sonar"] and files_found["sbom"] and files_found["zap"]):
            st.error("The ZIP file must contain Sonar, SBOM, and ZAP reports (e.g. 'sonar_report.xlsx', 'sbom_report.xlsx', 'zap_report.html').")
        else:
            with st.spinner("🔄 Deep Scan in Progress... Contacting AI Advisor..."):
                try:
                    files_to_send = {
                        "sonar_file": files_found["sonar"],
                        "sbom_file": files_found["sbom"],
                        "zap_file": files_found["zap"]
                    }
                    
                    response = requests.post(API_URL, files=files_to_send, timeout=300)
                    
                    if response.status_code == 200:
                        data = response.json()
                        
                        # --- DECISION BANNER ---
                        decision = data.get("decision", "REVIEW")
                        combined_risk = data.get("combined_risk", 0)
                        
                        if decision == "MERGE":
                            st.success(f"✅ **SAFE TO MERGE** (Overall Risk: {combined_risk}%)")
                        elif decision == "DO_NOT_MERGE":
                            st.error(f"❌ **DO NOT MERGE** (Overall Risk: {combined_risk}%)")
                        else:
                            st.warning(f"⚠️ **MANUAL REVIEW REQUIRED** (Overall Risk: {combined_risk}%)")
                        
                        # --- AI ADVISORY SECTION (TOP PRIORITY) ---
                        st.markdown('<div class="section-header">🤖 AI Security Advisor</div>', unsafe_allow_html=True)
                        advisory = data.get("ai_advisory", {})
                        if advisory and advisory.get("invoked"):
                            suggestion = advisory.get("merge_suggestion", {})
                            st.info(f"**Suggested Decision:** {suggestion.get('suggested_decision')}")
                            st.write(f"**Overall Reasoning:** {suggestion.get('overall_reasoning')}")
                            
                            cols = st.columns(3)
                            with cols[0]:
                                st.write("**Sonar Analysis**")
                                st.caption(suggestion.get("sonar_analysis"))
                            with cols[1]:
                                st.write("**SBOM Analysis**")
                                st.caption(suggestion.get("sbom_analysis"))
                            with cols[2]:
                                st.write("**ZAP Analysis**")
                                st.caption(suggestion.get("zap_analysis"))
                                
                            # Items in Tabular Format
                            with st.expander("🔍 View Detailed AI Insights"):
                                items = advisory.get("items", [])
                                if items:
                                    table_data = []
                                    for idx, item in enumerate(items):
                                        table_data.append({
                                            "Sr.": idx + 1,
                                            "Category": item.get("category"),
                                            "Issue Occurred": item.get("title"),
                                            "Remediation": item.get("remediation"),
                                            "Severity": item.get("severity")
                                        })
                                    st.table(pd.DataFrame(table_data))
                                else:
                                    st.info("No detailed insights available.")
                        else:
                            st.info("AI Advisory was not invoked or returned no data.")

                        # --- METRICS ---
                        st.markdown('<div class="section-header">📊 Risk Metrics</div>', unsafe_allow_html=True)
                        m_cols = st.columns(4)
                        m_cols[0].metric("Overall Risk", f"{combined_risk}%", delta_color="inverse")
                        m_cols[1].metric("Sonar Risk", f"{data.get('sonar_risk')}%")
                        m_cols[2].metric("SBOM Risk", f"{data.get('sbom_risk')}%")
                        m_cols[3].metric("ZAP Risk", f"{data.get('zap_risk')}%")
                        
                        # --- DETAILED TABS ---
                        st.markdown('<div class="section-header">📖 Report Details</div>', unsafe_allow_html=True)
                        tab1, tab2, tab3 = st.tabs(["🛡️ Sonar Issues", "📦 SBOM Vulnerabilities", "⚡ ZAP Alerts"])
                        
                        with tab1:
                            sonar_issues = data.get("sonar_issues", [])
                            if sonar_issues:
                                df_sonar = pd.DataFrame(sonar_issues)
                                st.dataframe(df_sonar, use_container_width=True)
                            else:
                                st.write("No major issues detected in Sonar.")
                                
                        with tab2:
                            sbom_vulns = data.get("sbom_vulnerabilities", [])
                            if sbom_vulns:
                                df_sbom = pd.DataFrame(sbom_vulns)
                                st.dataframe(df_sbom, use_container_width=True)
                            else:
                                st.write("No major vulnerabilities detected in SBOM.")
                                
                        with tab3:
                            zap_alerts = data.get("zap_alerts", [])
                            if zap_alerts:
                                df_zap = pd.DataFrame(zap_alerts)
                                st.dataframe(df_zap, use_container_width=True)
                            else:
                                st.write("No major alerts detected in ZAP.")

                    else:
                        st.error(f"Error from API: {response.status_code} - {response.text}")
                except Exception as e:
                    st.error(f"Failed to connect to backend: {str(e)}")

else:
    # Landing State
    st.image("https://img.freepik.com/free-vector/security-analysts-using-big-data-dashboards-protect-data-security-operations-center-cyber-security-system-information-security-intelligence-concept-vector-isolated-illustration_335657-2244.jpg", width=600)
    st.info("👈 Please upload your scan reports in a single **ZIP file** in the sidebar and click 'Run AI Analysis' to begin.")
