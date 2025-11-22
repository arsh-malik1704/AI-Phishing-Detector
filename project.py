import os
import re
from datetime import datetime
from urllib.parse import urlparse

import streamlit as st
import requests
import dns.resolver
import whois
from validators import email as is_valid_email
from bs4 import BeautifulSoup

# --- Config ---
API_KEY = os.getenv("GROQ_API_KEY") or st.secrets.get("GROQ_API_KEY", "")
TRUSTED_DOMAINS = {"google.com", "microsoft.com", "github.com"}
BLOCKED_DOMAINS = {"bad-domain.com", "malicious.org"}
MAX_SEGMENT_LENGTH = 2000
MODEL_NAME = "groq/compound"

# --- Streamlit Setup ---
st.set_page_config(page_title="AI Phishing Scanner", layout="centered")
st.header("📧 AI-Powered Phishing Detector & Responder")

# --- User Inputs ---
email_sender = st.text_input("Sender Email:")
email_body = st.text_area("Paste Email Content (plain text or HTML):", height=250)

if email_body:
    st.markdown("### 📨 Email Preview", unsafe_allow_html=True)
    st.markdown(email_body, unsafe_allow_html=True)

if st.button("Run Analysis"):

    # --- Basic Validation ---
    if not API_KEY:
        st.error("Missing API key! Please set GROQ_API_KEY in environment or Streamlit secrets.")
        st.stop()
    if not is_valid_email(email_sender or ""):
        st.error("Please provide a valid sender email address.")
        st.stop()
    if not email_body.strip():
        st.warning("Paste email content for analysis.")
        st.stop()

    # --- Sender Domain Checks ---
    domain_name = email_sender.split("@")[-1].lower()
    st.markdown("### 📨 Sender Domain Summary")

    domain_status = []
    try:
        dns.resolver.resolve(domain_name, "MX")
        domain_status.append(("MX Record", "✅ Found", "green"))
    except:
        domain_status.append(("MX Record", "❌ Not found", "red"))

    whitelist_status = "✅ Whitelisted" if domain_name in TRUSTED_DOMAINS else "ℹ️ Not whitelisted"
    whitelist_color = "green" if domain_name in TRUSTED_DOMAINS else "gray"
    domain_status.append(("Whitelist Check", whitelist_status, whitelist_color))

    blacklist_status = "⚠️ Blacklisted" if domain_name in BLOCKED_DOMAINS else "✅ Not blacklisted"
    blacklist_color = "red" if domain_name in BLOCKED_DOMAINS else "green"
    domain_status.append(("Blacklist Check", blacklist_status, blacklist_color))

    # Display domain table
    st.markdown("| Check | Status |")
    st.markdown("|-------|--------|")
    for check, status, _color in domain_status:
        st.markdown(f"| {check} | {status} |")

    # --- URL Extraction & Checks ---
    st.markdown("### 🌐 URL Analysis")
    text_urls = set(re.findall(r"https?://[^\s]+", email_body))
    soup = BeautifulSoup(email_body, "html.parser")
    html_links = {a["href"] for a in soup.find_all("a", href=True)}
    all_urls = text_urls | html_links

    if not all_urls:
        st.info("No URLs detected in the email.")
    else:
        url_data = []
        for link in all_urls:
            parsed_link = urlparse(link)
            netloc = parsed_link.netloc.lower()
            # Check reachability
            try:
                r = requests.head(link, timeout=5, allow_redirects=True)
                status = r.status_code
                scheme = parsed_link.scheme.upper()
                if status < 400 and scheme == "HTTPS":
                    url_data.append((link, f"🟢 Reachable ({status}), HTTPS", "green"))
                elif status < 400:
                    url_data.append((link, f"🟡 Reachable ({status}), Not HTTPS", "orange"))
                else:
                    url_data.append((link, f"🔴 HTTP {status}", "red"))
            except:
                url_data.append((link, "❌ Not reachable", "red"))

            # Domain age
            try:
                w = whois.whois(netloc)
                creation = w.creation_date
                if isinstance(creation, list):
                    creation = creation[0]
                if creation:
                    age = (datetime.utcnow() - creation).days
                    age_status = f"⚠️ New domain ({age} days)" if age < 30 else f"✅ Domain age: {age} days"
                    url_data[-1] = (link, f"{url_data[-1][1]} | {age_status}", url_data[-1][2])
            except:
                url_data[-1] = (link, f"{url_data[-1][1]} | WHOIS unavailable", url_data[-1][2])

        # Display URL table
        st.markdown("| URL | Status |")
        st.markdown("|-----|--------|")
        for url, status, _color in url_data:
            st.markdown(f"| {url} | {status} |")

    # --- Split Email Into Segments ---
    segments = [email_body[i:i + MAX_SEGMENT_LENGTH] for i in range(0, len(email_body), MAX_SEGMENT_LENGTH)]

    # --- Analyze Each Segment ---
    segment_results = []
    for idx, seg in enumerate(segments, start=1):
        prompt = (
            f"You are a cybersecurity analyst. Analyze segment {idx}/{len(segments)}:\n\n"
            f"\"\"\"{seg}\"\"\"\n\nList phishing indicators."
        )
        headers = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}
        payload = {"model": MODEL_NAME, "messages": [
            {"role": "system", "content": "You are a cybersecurity analyst."},
            {"role": "user", "content": prompt}
        ]}
        with st.expander(f"Segment {idx} Analysis"):
            resp = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=headers, json=payload, timeout=60)
            if resp.status_code == 200:
                analysis = resp.json()['choices'][0]['message']['content']
                st.markdown(analysis)
                segment_results.append(analysis)
            else:
                st.error(f"Segment {idx} error: HTTP {resp.status_code}")

    # --- Consolidated Final AI Analysis ---
    combined_results = "\n\n".join(segment_results)
    final_prompt = (
        f"You are an AI cybersecurity assistant. Based on the segment analyses:\n\n{combined_results}\n\n"
        "Provide:\n"
        "1. Overall phishing risk (High / Medium / Low)\n"
        "2. Reasoning summary\n"
        "3. Recommended action\n"
        "4. Safe response suggestion\n"
        "5. Final summary"
    )

    headers = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}
    payload = {"model": MODEL_NAME, "messages": [
        {"role": "system", "content": "You are a cybersecurity analyst."},
        {"role": "user", "content": final_prompt}
    ]}

    st.markdown("### 🔍 Final Threat Assessment")
    with st.spinner("Generating final summary…"):
        final_resp = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=headers, json=payload, timeout=60)
        if final_resp.status_code == 200:
            st.success(final_resp.json()['choices'][0]['message']['content'])
        else:
            st.error(f"Error {final_resp.status_code}: {final_resp.text}")
