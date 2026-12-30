
import streamlit as st
from detector import analyze_url

# Page configuration
st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="centered"
)

# Application title
st.title("🛡️ Phishing URL Detector")

st.write(
    "A cybersecurity tool that analyses URLs "
    "and identifies potential phishing indicators."
)

st.divider()

st.info(
    "Enter a website URL below to analyse its security indicators."
)

# URL input
url = st.text_input(
    "Website URL",
    placeholder="https://example.com"
)

# Analyse button
if st.button("Analyse URL", type="primary"):

    if not url.strip():
        st.error("Please enter a URL first.")

    else:
        result = analyze_url(url)

        if result["risk_level"] == "Invalid URL":
            st.error("Invalid URL. Please check your input.")

        else:
            st.divider()
            st.subheader("Analysis Results")

            score = result["risk_score"]
            level = result["risk_level"]

            st.metric("Risk Score", f"{score}/100")

            st.progress(score / 100)

            if level == "High Risk":
                st.error("🚨 High Risk")

            elif level == "Suspicious":
                st.warning("⚠️ Suspicious")

            else:
                st.success("✅ Low Risk")

            st.subheader("Detection Indicators")

            for reason in result["reasons"]:
                st.write(f"• {reason}")

            st.caption(
                "Results are based on heuristic analysis "
                "and do not guarantee website safety."
            )

st.divider()

st.caption("Phishing URL Detector | Cybersecurity Project")
