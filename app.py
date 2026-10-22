import streamlit as st
from detector.dns_analyzer import analyze_domain

st.set_page_config(
    page_title="CyberGuard AI | DNS Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ---------- DARK CYBERSECURITY THEME ----------
st.markdown("""
<style>
    .stApp {
        background: linear-gradient(135deg, #07111f 0%, #0b1628 55%, #101d33 100%);
        color: #e5edf8;
    }

    .block-container {
        max-width: 1150px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    h1, h2, h3, p, label {
        color: #e5edf8 !important;
    }

    .hero {
        background: linear-gradient(120deg, #102541, #102e48);
        border: 1px solid #244768;
        border-radius: 18px;
        padding: 28px;
        margin-bottom: 24px;
    }

    .eyebrow {
        color: #38bdf8 !important;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 3px;
        text-transform: uppercase;
    }

    .hero h1 {
        font-size: 38px;
        margin: 8px 0;
    }

    .hero p {
        color: #a9bdd4 !important;
        margin-bottom: 0;
    }

    .panel {
        background: #101e32;
        border: 1px solid #263c56;
        border-radius: 15px;
        padding: 22px;
        margin: 12px 0;
    }

    .panel-title {
        color: #8ba6c5 !important;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 1.5px;
        text-transform: uppercase;
    }

    .score {
        font-size: 42px;
        font-weight: 800;
        margin-top: 8px;
    }

    .risk {
        display: inline-block;
        padding: 7px 15px;
        border-radius: 8px;
        font-weight: 800;
        font-size: 15px;
        letter-spacing: 1px;
    }

    .reason {
        background: #14253b;
        border-left: 3px solid #38bdf8;
        border-radius: 7px;
        padding: 12px 14px;
        margin: 9px 0;
        color: #d6e4f4;
    }

    .footer {
        text-align: center;
        color: #7186a1;
        font-size: 12px;
        margin-top: 32px;
    }

    div[data-testid="stTextInput"] input {
        background-color: #0b1729;
        color: #f1f5f9;
        border: 1px solid #35516f;
        border-radius: 9px;
    }

    div.stButton > button {
        background: linear-gradient(90deg, #0284c7, #2563eb);
        color: white;
        border: none;
        border-radius: 9px;
        font-weight: 700;
        min-height: 45px;
        width: 100%;
    }

    div.stButton > button:hover {
        border: 1px solid #7dd3fc;
        color: white;
    }

    div[data-testid="stProgressBar"] > div {
        background-color: #23364e;
    }

    div[data-testid="stProgressBar"] > div > div {
        background-color: #38bdf8;
    }

    hr {
        border-color: #263c56;
    }
</style>
""", unsafe_allow_html=True)


# ---------- HEADER ----------
st.markdown("""
<div class="hero">
    <div class="eyebrow">🛡 DNS SECURITY MONITOR</div>
    <h1>CyberGuard AI</h1>
    <p>DNS Tunneling Risk Analyzer</p>
    <p>Analyze domain characteristics and identify potentially suspicious patterns.</p>
</div>
""", unsafe_allow_html=True)


# ---------- DOMAIN SCANNER ----------
st.markdown('<div class="panel-title">Domain Scanner</div>',
            unsafe_allow_html=True)

with st.form("domain_scan_form"):
    domain = st.text_input(
        "Enter DNS domain",
        placeholder="example.com"
    )
    submitted = st.form_submit_button("🔍  SCAN DOMAIN")


# ---------- ANALYSIS ----------
if submitted:
    if not domain.strip():
        st.warning("Please enter a domain first.")
    else:
        try:
            result = analyze_domain(domain.strip())

            score = result["risk_score"]
            level = result["risk_level"]
            entropy = result["entropy"]

            risk_colors = {
                "LOW": ("#22c55e", "#123524"),
                "MEDIUM": ("#facc15", "#403516"),
                "HIGH": ("#fb923c", "#452619"),
                "CRITICAL": ("#f87171", "#451d26"),
            }

            foreground, background = risk_colors.get(
                level, ("#38bdf8", "#102e48")
            )

            st.markdown("---")
            st.markdown("### Analysis Results")

            col1, col2, col3 = st.columns(3)

            with col1:
                st.markdown(f"""
                <div class="panel">
                    <div class="panel-title">Risk Score</div>
                    <div class="score" style="color:{foreground}">
                        {score}<span style="font-size:18px;color:#8ba6c5"> / 100</span>
                    </div>
                </div>
                """, unsafe_allow_html=True)

            with col2:
                st.markdown(f"""
                <div class="panel">
                    <div class="panel-title">Risk Level</div>
                    <div style="margin-top:17px">
                        <span class="risk"
                        style="color:{foreground};background:{background}">
                            {level}
                        </span>
                    </div>
                </div>
                """, unsafe_allow_html=True)

            with col3:
                st.markdown(f"""
                <div class="panel">
                    <div class="panel-title">Character Entropy</div>
                    <div class="score" style="color:#38bdf8">
                        {entropy:.2f}
                    </div>
                </div>
                """, unsafe_allow_html=True)

            st.progress(score, text=f"Risk score: {score}/100")

            st.markdown(
                '<div class="panel-title">Analysis Findings</div>',
                unsafe_allow_html=True
            )

            if result["reasons"]:
                for reason in result["reasons"]:
                    st.markdown(
                        f'<div class="reason">• {reason}</div>',
                        unsafe_allow_html=True
                    )
            else:
                st.success("No major suspicious indicators found.")

            st.markdown("""
            <p style="color:#8ba6c5 !important;font-size:12px">
                This score is a rule-based estimate. It does not confirm
                whether a domain is malicious or conducting DNS tunneling.
            </p>
            """, unsafe_allow_html=True)


        except ValueError as error:
            st.warning(str(error))
        except Exception as error:
            st.error(f"Analysis failed: {error}")


# ---------- FOOTER ----------
st.markdown("""
<div class="footer">
    CYBERGUARD AI · DNS SECURITY PROJECT · RULE-BASED ANALYSIS
</div>
""", unsafe_allow_html=True)
