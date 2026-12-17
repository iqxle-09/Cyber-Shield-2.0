import streamlit as st
import re
import ipaddress
import pandas as pd
from urllib.parse import urlparse
from datetime import datetime


# ---------------- PAGE SETTINGS ----------------
st.set_page_config(page_title="Cyber Shield 2.0", page_icon="🛡️", layout="wide")


# ---------------- CUSTOM DESIGN ----------------
st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #06101e, #0b1c32);
    color: white;
}
h1, h2, h3 { color: #38bdf8; }
div[data-testid="stMetric"] {
    background: #102640;
    border: 1px solid #1d5278;
    padding: 18px;
    border-radius: 15px;
}
/* Force all text inside metric cards white, including Streamlit labels. */
div[data-testid="stMetric"],
div[data-testid="stMetric"] * {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}
/* Ensure metric labels AND numbers are white, including nested elements. */
div[data-testid="stMetric"] div[data-testid="stMetricLabel"],
div[data-testid="stMetric"] div[data-testid="stMetricLabel"] *,
div[data-testid="stMetric"] div[data-testid="stMetricValue"],
div[data-testid="stMetric"] div[data-testid="stMetricValue"] *,
div[data-testid="stMetric"] div[data-testid="stMetricDelta"],
div[data-testid="stMetric"] div[data-testid="stMetricDelta"] * {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}
.stButton button {
    background: #0284c7;
    color: white;
    border-radius: 10px;
    border: none;
    height: 45px;
    font-weight: bold;
}
.stButton button:hover {
    background: #0369a1;
    border: 1px solid #38bdf8;
}
section[data-testid="stSidebar"] { background: #081729; }
/* Sidebar title, captions, navigation labels and radio options */
section[data-testid="stSidebar"] h1,
section[data-testid="stSidebar"] h2,
section[data-testid="stSidebar"] h3,
section[data-testid="stSidebar"] p,
section[data-testid="stSidebar"] span,
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] div[data-testid="stWidgetLabel"] *,
section[data-testid="stSidebar"] div[data-testid="stMarkdownContainer"] * {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}
section[data-testid="stSidebar"] div[role="radiogroup"] label * {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}


/* Keep text dark inside the light-green sidebar system status alert. */
section[data-testid="stSidebar"] div[data-testid="stAlert"] *,
section[data-testid="stSidebar"] div[role="alert"] * {
    color: #102033 !important;
    -webkit-text-fill-color: #102033 !important;
}
/* Threat scanner: readable label and typed text */
div[data-testid="stTextArea"] label,
div[data-testid="stTextArea"] label * {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}
div[data-testid="stTextArea"] textarea {
    background-color: #ffffff !important;
    color: #102033 !important;
    -webkit-text-fill-color: #102033 !important;
    caret-color: #102033 !important;
    border: 1px solid #38bdf8 !important;
}
div[data-testid="stTextArea"] textarea::placeholder {
    color: #64748b !important;
    -webkit-text-fill-color: #64748b !important;
    opacity: 1;
}
div[data-testid="stDataFrame"] {
    border: 1px solid #1d5278;
    border-radius: 10px;
}
</style>
""", unsafe_allow_html=True)


# ---------------- SESSION DATA ----------------
if "history" not in st.session_state:
    st.session_state.history = []
if "last_result" not in st.session_state:
    st.session_state.last_result = None


# ---------------- DETECTION DATABASE ----------------
URGENT_WORDS = [
    "urgent", "immediately", "act now", "account blocked", "verify now",
    "limited time", "final warning", "suspended account"
]
SENSITIVE_WORDS = [
    "password", "bank details", "credit card", "otp", "pin number",
    "security code", "login details"
]
PRIZE_WORDS = [
    "you won", "free iphone", "lottery winner", "claim your prize",
    "congratulations winner", "free money", "cash reward"
]
THREAT_WORDS = [
    "click here", "confirm your account", "update payment",
    "reset password", "avoid suspension", "send money"
]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "shorturl.at"]


# ---------------- SCANNING FUNCTION ----------------
def scan_message(message):
    score = 0
    reasons = []
    urls_found = []
    text = message.lower()


    categories = [
        (URGENT_WORDS, 2, "Urgent or threatening language"),
        (SENSITIVE_WORDS, 3, "Requests for sensitive information"),
        (PRIZE_WORDS, 2, "Unrealistic prize or reward"),
        (THREAT_WORDS, 2, "Suspicious action requested")
    ]
    for words, points, description in categories:
        found = [word for word in words if word in text]
        if found:
            score += points
            reasons.append(f"{description}: {', '.join(found)}")


    urls = re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', message, re.IGNORECASE)
    for url in urls:
        url = url.rstrip(".,!?;:)]}")
        if url.startswith("www."):
            url = "http://" + url
        try:
            parsed = urlparse(url)
            host = parsed.hostname
        except ValueError:
            continue
        if not host:
            continue
        host = host.lower()
        urls_found.append(url)
        if parsed.scheme == "http":
            score += 2
            reasons.append(f"Unencrypted HTTP connection: {host}")
        if host in SHORTENERS:
            score += 3
            reasons.append(f"Shortened URL detected: {host}")
        try:
            ipaddress.ip_address(host)
            score += 3
            reasons.append(f"Website uses an IP address: {host}")
        except ValueError:
            pass
        if host.count("-") >= 3:
            score += 1
            reasons.append(f"Unusual number of hyphens in domain: {host}")
        if len(host) > 40:
            score += 1
            reasons.append(f"Unusually long domain: {host}")
        if host.endswith((".zip", ".mov")):
            score += 1
            reasons.append(f"Domain uses a less familiar extension: {host}")


    if score >= 7:
        result, color, level = "DANGEROUS", "🔴", "High Risk"
    elif score >= 3:
        result, color, level = "SUSPICIOUS", "🟠", "Medium Risk"
    else:
        result, color, level = "SAFE-LOOKING", "🟢", "Low Risk"
    return {
        "score": score, "result": result, "color": color,
        "level": level, "reasons": reasons, "urls": urls_found
    }


# ---------------- SIDEBAR ----------------
st.sidebar.title("🛡️ CYBER SHIELD")
st.sidebar.caption("Version 2.0 | Security System")
page = st.sidebar.radio("NAVIGATION", [
    "🏠 Dashboard", "🔍 Threat Scanner", "📋 Scan History",
    "🌐 Security Guide", "ℹ️ About Project"
])
st.sidebar.divider()
st.sidebar.success("SYSTEM STATUS: ONLINE")
st.sidebar.caption("Educational cybersecurity prototype")


# ---------------- HEADER ----------------
st.title("🛡️ CYBER SHIELD")
st.subheader("SMART PHISHING & SCAM DETECTION SYSTEM")
st.caption("Protecting digital users through intelligent warning-sign analysis.")
st.divider()


# ---------------- DASHBOARD ----------------
if page == "🏠 Dashboard":
    st.header("📊 SECURITY COMMAND CENTER")
    history = st.session_state.history
    total = len(history)
    dangerous = sum(x["Result"] == "DANGEROUS" for x in history)
    suspicious = sum(x["Result"] == "SUSPICIOUS" for x in history)
    safe = total - dangerous - suspicious


    c1, c2, c3, c4 = st.columns(4)
    c1.metric("TOTAL SCANS", total)
    c2.metric("SAFE-LOOKING", safe)
    c3.metric("SUSPICIOUS", suspicious)
    c4.metric("DANGEROUS", dangerous)
    st.divider()


    left, right = st.columns(2)
    with left:
        st.subheader("📈 Threat Statistics")
        if total > 0:
            chart = pd.DataFrame({
                "Threat Type": ["Safe", "Suspicious", "Dangerous"],
                "Scans": [safe, suspicious, dangerous]
            })
            st.bar_chart(chart.set_index("Threat Type"), color="#38bdf8")
        else:
            st.info("Your security statistics will appear after scanning.")
    with right:
        st.subheader("🛰️ System Monitoring")
        st.success("Message detection: Active")
        st.success("URL analysis: Active")
        st.success("Risk calculation: Active")
        st.success("History tracking: Active")
        st.info("Monitoring indicators show the available features of this local application.")
    st.divider()
    st.subheader("⚡ Latest Security Activity")
    if history:
        recent = pd.DataFrame(history[-5:][::-1])
        st.dataframe(recent, use_container_width=True, hide_index=True)
    else:
        st.info("No security activity recorded yet.")


# ---------------- THREAT SCANNER ----------------
elif page == "🔍 Threat Scanner":
    st.header("🔍 ADVANCED THREAT SCANNER")
    st.write("Analyze suspicious messages, emails and website links.")
    message = st.text_area(
        "ENTER MESSAGE OR WEBSITE URL",
        placeholder="Example: Your account is blocked! Verify now at http://example.com",
        height=180
    )
    if st.button("🚀 ANALYZE THREAT", use_container_width=True):
        if not message.strip():
            st.warning("Please enter a message first.")
        else:
            result = scan_message(message)
            st.session_state.last_result = result
            record = {
                "Date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Message": message[:80],
                "Result": result["result"],
                "Risk Score": result["score"],
                "URLs Found": len(result["urls"])
            }
            st.session_state.history.append(record)


    result = st.session_state.last_result
    if result:
        st.divider()
        st.subheader("🧠 ANALYSIS REPORT")
        a, b, c = st.columns(3)
        a.metric("RISK SCORE", result["score"])
        b.metric("THREAT LEVEL", result["level"])
        c.metric("URLS DETECTED", len(result["urls"]))
        st.progress(min(result["score"] / 15, 1.0))
        if result["result"] == "DANGEROUS":
            st.error("🔴 DANGEROUS: Multiple serious warning signs detected!")
        elif result["result"] == "SUSPICIOUS":
            st.warning("🟠 SUSPICIOUS: This message requires caution.")
        else:
            st.success("🟢 SAFE-LOOKING: No major warning signs detected.")


        st.subheader("🔎 DETECTED WARNING SIGNS")
        if result["reasons"]:
            for reason in result["reasons"]:
                st.warning("⚠️ " + reason)
        else:
            st.success("No warning signs from the detection rules were found.")
        st.subheader("🌐 URL INSPECTION")
        if result["urls"]:
            for url in result["urls"]:
                st.code(url)
        else:
            st.info("No website links found in this message.")
        st.divider()
        st.subheader("🛡️ SECURITY RECOMMENDATION")
        if result["result"] == "DANGEROUS":
            st.error("Do not click suspicious links or share personal information. Verify the sender using an official channel.")
        elif result["result"] == "SUSPICIOUS":
            st.warning("Check the sender and website independently before taking any action.")
        else:
            st.info("Always verify unexpected messages. A low score does not guarantee safety.")
        st.caption("Detection is rule-based. This application does not verify website reputation or guarantee threat detection.")


# ---------------- HISTORY ----------------
elif page == "📋 Scan History":
    st.header("📋 SECURITY SCAN HISTORY")
    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.divider()
        csv = df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇️ DOWNLOAD SCAN REPORT", data=csv,
            file_name="cyber_shield_report.csv", mime="text/csv",
            use_container_width=True
        )
        if st.button("🗑️ CLEAR HISTORY"):
            st.session_state.history = []
            st.session_state.last_result = None
            st.rerun()
    else:
        st.info("No scans have been recorded yet.")


# ---------------- SECURITY GUIDE ----------------
elif page == "🌐 Security Guide":
    st.header("🌐 DIGITAL SECURITY GUIDE")
    st.subheader("How to identify phishing attacks")
    with st.expander("📩 Suspicious Emails"):
        st.write("""
        - Check the sender's email address.
        - Be careful with unexpected attachments.
        - Avoid messages creating unnecessary urgency.
        - Never share passwords or OTP codes.
        """)
    with st.expander("🔗 Suspicious Websites"):
        st.write("""
        - Check the spelling of the website domain.
        - Be careful with shortened links.
        - Look for unexpected redirects.
        - HTTPS alone does not mean a website is trustworthy.
        """)
    with st.expander("💳 Online Payment Scams"):
        st.write("""
        - Never share banking OTPs.
        - Verify payment requests independently.
        - Do not trust unexpected prize messages.
        - Contact your bank through official channels.
        """)
    with st.expander("🔐 Password Safety"):
        st.write("""
        - Use strong and unique passwords.
        - Enable two-factor authentication.
        - Never share login credentials.
        - Change compromised passwords immediately.
        """)


# ---------------- ABOUT PROJECT ----------------
elif page == "ℹ️ About Project":
    st.header("ℹ️ ABOUT CYBER SHIELD")
    st.markdown("""
    ### 🎯 Project Objective
    Cyber Shield is a Python-based cybersecurity project
    designed to identify common phishing and online scam warning signs.


    ### ⚙️ Technologies Used
    - Python
    - Streamlit
    - Pandas
    - Regular Expressions
    - IP Address Analysis
    - URL Parsing


    ### 🧠 How Does It Work?
    1. The user enters a message or website link.
    2. The program checks for suspicious words.
    3. It analyzes any detected website URLs.
    4. A risk score is calculated.
    5. The system displays a security report.


    ### 🚀 Main Features
    - Message threat detection
    - Website URL inspection
    - Risk scoring system
    - Warning sign identification
    - Security dashboard
    - Scan history
    - Downloadable reports


    ### ⚠️ Project Limitation
    This is an educational rule-based detection system.
    It cannot guarantee that every scam or phishing attack will be detected.
    """)
    st.success("THINK BEFORE YOU CLICK! 🛡️")


# ---------------- FOOTER ----------------
st.divider()
st.caption("CYBER SHIELD 2.0 | Student Cybersecurity Project | Stay Alert. Stay Protected.")