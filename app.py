"""Streamlit dashboard for educational phishing URL screening."""

from pathlib import Path
from datetime import datetime, timezone
import os

import joblib
import pandas as pd
import streamlit as st

from src.features import feature_frame, heuristic_assessment, validate_url
from src.reputation import ReputationLookupError, lookup_phishtank
from src.cloaking import CloakingScanError, scan_two_personas

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "phishing_url_model.joblib"

st.set_page_config(page_title="PhishGuard | URL checker", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
:root{--ink:#15221e;--paper:#f1efe5;--white:#fffdf5;--blue:#155eef;--lime:#d8ff5e;--muted:#626a61;--line:#18241f}
.stApp{background-color:var(--paper);background-image:linear-gradient(#18241f0a 1px,transparent 1px),linear-gradient(90deg,#18241f0a 1px,transparent 1px);background-size:28px 28px;color:var(--ink)}
[data-testid="stHeader"]{background:transparent}[data-testid="stMain"]{color:var(--ink)}
[data-testid="stMainBlockContainer"]{max-width:1250px;padding-top:2rem}
h1,h2,h3{font-family:Georgia,'Times New Roman',serif!important;color:var(--ink)!important;letter-spacing:-.04em!important}
.field-head{display:grid;grid-template-columns:1fr 190px;gap:24px;align-items:end;border-bottom:2px solid var(--line);padding:8px 0 24px;margin:10px 0 24px}
.field-kicker{font:700 11px ui-monospace,Consolas,monospace;letter-spacing:1.5px;color:var(--blue)}
.field-title{font:700 clamp(44px,7vw,78px)/.92 Georgia,serif;letter-spacing:-4px;color:var(--ink);margin:15px 0 18px}
.field-copy{color:var(--muted);font-size:17px;max-width:660px}
.field-stamp{background:var(--lime);border:1.5px solid var(--line);box-shadow:5px 5px 0 var(--line);padding:15px;transform:rotate(2deg);font:700 11px/1.6 ui-monospace,Consolas,monospace;letter-spacing:.7px}
.lab-card{background:var(--white);border:1.5px solid var(--line);padding:20px 22px;margin:10px 0 20px;box-shadow:4px 4px 0 var(--line)}
.persona{background:#e7edff;border:1.5px solid var(--line);padding:15px;min-height:110px}
.persona-alt{background:#e8f4cf}
.persona-label{font:700 11px ui-monospace,Consolas,monospace;letter-spacing:1px;color:var(--blue)}
.persona-copy{font:14px/1.5 ui-monospace,Consolas,monospace;color:var(--ink);margin-top:9px}
div[data-testid="stAlert"]{border-radius:2px;border:1.5px solid var(--line);box-shadow:3px 3px 0 var(--line)}
button[kind="primary"],[data-testid="stDownloadButton"] button{background:var(--blue)!important;border-radius:2px!important;box-shadow:3px 3px 0 var(--line)!important;font:700 13px ui-monospace,Consolas,monospace!important}
[data-testid="stMetric"]{background:var(--white);border:1.5px solid var(--line);border-radius:2px;padding:15px;box-shadow:3px 3px 0 var(--line)}
[data-testid="stMetricLabel"]{font:700 11px ui-monospace,Consolas,monospace!important;letter-spacing:.5px;color:var(--muted)!important}
[data-testid="stMetricValue"]{font-family:ui-monospace,Consolas,monospace!important;color:var(--ink)!important}
[data-testid="stTabs"] [role="tab"]{font:700 12px ui-monospace,Consolas,monospace}
[data-testid="stProgressBar"]>div>div{background:var(--blue)!important}
[data-testid="stTextInput"] input{background:var(--white);border:1.5px solid var(--line);border-radius:2px;color:var(--ink)}
@media(max-width:700px){.field-head{grid-template-columns:1fr}.field-title{letter-spacing:-2px}}
</style>
<div class="field-head"><div><div class="field-kicker">THREAT REVIEW / FIELD NOTE 01</div><div class="field-title">Pause before<br>you click.</div><div class="field-copy">A security field lab for reading suspicious links. URL-only checks stay local; live checks are opt-in.</div></div><div class="field-stamp">PHISHGUARD<br>LOCAL ANALYSIS<br>LIVE / OPT-IN<br>FIELD LAB / 2026</div></div>
""", unsafe_allow_html=True)
if not MODEL_PATH.exists():
    st.info("Train the starter model first: `python src/train_model.py`")
    st.stop()

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

model = load_model()
single_tab, cloak_tab, batch_tab, about_tab = st.tabs(["01 / URL review", "02 / Cloaking lab", "03 / Batch CSV", "Field notes"])

with single_tab:
    st.subheader("01 / Inspect URL signals; use live checks only when needed")
    url = st.text_input("URL", placeholder="https://example.com/sign-in")
    share_with_phishtank = st.checkbox(
        "Send the full URL to PhishTank for a live reputation check",
        help="This sends the complete URL, including its path and query string, to PhishTank. Leave unchecked to keep the URL on this machine.",
    )
    st.caption("Live reputation is optional. Selecting it sends the entire URL, including private IDs or tokens, to PhishTank. Review the link before sharing it.")
    if st.button("Analyze URL", type="primary"):
        if not url.strip() or not validate_url(url):
            st.error("Enter a valid HTTP(S) URL with a public hostname, up to 2,048 characters.")
        else:
            probability = float(model.predict_proba(feature_frame([url]))[0, 1])
            left, right = st.columns(2)
            left.metric("Model phishing score", f"{probability:.0%}")
            if probability >= 0.5:
                right.error("Suspicious pattern")
            else:
                right.success("Fewer suspicious patterns detected")
            st.progress(probability)
            assessment = heuristic_assessment(url)
            st.markdown("### SIGNAL LEDGER / 02")
            metric_col, level_col = st.columns(2)
            metric_col.metric("Rule-based caution score", f"{assessment['score']}/100")
            level_col.write(f"**{assessment['level']}**")
            st.progress(assessment["score"])
            for signal in assessment["signals"]:
                if signal.startswith("+"):
                    st.warning(signal)
                else:
                    st.info(signal)
            if share_with_phishtank:
                st.markdown("### LIVE REPUTATION / PHISHTANK")
                api_key = os.environ.get("PHISHTANK_APP_KEY", "")
                try:
                    live_result = lookup_phishtank(url.strip(), api_key or None)
                    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    if live_result["in_database"] and live_result["verified"] and live_result["valid"]:
                        st.error("PhishTank reports this URL as a verified, currently valid phish.")
                    elif live_result["in_database"]:
                        st.warning("PhishTank has a record for this URL, but its current verification status needs review.")
                    else:
                        st.info("This exact URL was not found in PhishTank. That does not establish that it is safe.")
                    st.caption(f"Provider checked at {checked_at}. PhishTank's database is updated hourly, so newly created threats may not appear yet.")
                    if live_result["detail_url"]:
                        st.markdown(f"[View PhishTank record]({live_result['detail_url']})")
                except ReputationLookupError as exc:
                    st.warning(str(exc))
            st.caption("The machine-learning output is not calibrated. Heuristic points show visible URL patterns, not a probability. Check the hostname independently.")

with cloak_tab:
    st.subheader("02 / Dual-persona response comparison")
    st.markdown(
        '<div class="lab-card"><div class="field-kicker">LIVE INSPECTION / TWO REQUESTS</div>'
        '<p>Some sites return different page content depending on who is asking. Compare one browser-like request with a simulated crawler request and inspect the response differences.</p></div>',
        unsafe_allow_html=True,
    )
    persona_left, persona_right = st.columns(2)
    persona_left.markdown(
        '<div class="persona"><div class="persona-label">PERSONA A / BROWSER-LIKE</div>'
        '<div class="persona-copy">Common desktop browser identity<br>English language preference</div></div>',
        unsafe_allow_html=True,
    )
    persona_right.markdown(
        '<div class="persona persona-alt"><div class="persona-label">PERSONA B / SIMULATED CRAWLER</div>'
        '<div class="persona-copy">PhishGuard comparison identity<br>Not Googlebot or a search engine</div></div>',
        unsafe_allow_html=True,
    )
    cloak_url = st.text_input("Public URL to compare", placeholder="https://example.com/", key="cloaking_url")
    consent_cloak = st.checkbox(
        "I understand this sends two GET requests containing the full URL to the target site.",
        help="The target sees the scanner's network address. Query strings may contain private tokens or identifiers. The scan blocks direct IPs and private/reserved addresses, does not follow redirects, and does not run scripts.",
    )
    st.caption("Only scan sites you are authorized to inspect. Differences can be caused by localization, A/B testing, caching, or security filters.")
    if st.button("Run two-persona comparison", type="primary", disabled=not consent_cloak):
        if not cloak_url.strip() or not validate_url(cloak_url.strip()):
            st.error("Enter a valid HTTP(S) URL before scanning.")
        else:
            with st.spinner("Requesting two bounded responses…"):
                try:
                    comparison = scan_two_personas(cloak_url.strip())
                    browser_result, crawler_result = comparison["browser"], comparison["crawler"]
                    result_left, result_right = st.columns(2)
                    result_left.markdown(
                        f'<div class="persona"><div class="persona-label">BROWSER-LIKE RESPONSE</div>'
                        f'<div class="persona-copy">HTTP {browser_result["status"]}<br>Title: {browser_result["title"] or "(none)"}<br>Type: {browser_result["content_type"] or "(unknown)"}</div></div>',
                        unsafe_allow_html=True,
                    )
                    result_right.markdown(
                        f'<div class="persona persona-alt"><div class="persona-label">SIMULATED CRAWLER RESPONSE</div>'
                        f'<div class="persona-copy">HTTP {crawler_result["status"]}<br>Title: {crawler_result["title"] or "(none)"}<br>Type: {crawler_result["content_type"] or "(unknown)"}</div></div>',
                        unsafe_allow_html=True,
                    )
                    st.markdown("#### Response delta")
                    metric_col, signal_col = st.columns([1, 2])
                    metric_col.metric("Visible-text similarity", f"{comparison['similarity']:.0%}" if comparison["similarity"] is not None else "Not comparable")
                    for signal in comparison["signals"]:
                        signal_col.write(f"• {signal}")
                    if comparison["possible_cloaking"]:
                        st.warning("Possible persona-dependent response. This is a lead for review, not proof of cloaking or phishing.")
                    else:
                        st.success("No major response difference detected in this comparison.")
                    if browser_result["location"] or crawler_result["location"]:
                        st.caption("Redirects were not followed. Destination headers are shown below.")
                        st.dataframe(pd.DataFrame([
                            {"Persona": "Browser-like", "Location": browser_result["location"] or "(none)"},
                            {"Persona": "Simulated crawler", "Location": crawler_result["location"] or "(none)"},
                        ]), hide_index=True, use_container_width=True)
                except CloakingScanError as exc:
                    st.warning(str(exc))

with batch_tab:
    st.subheader("03 / Analyze a CSV of URLs")
    st.write("Upload a CSV containing a `url` column. The file is processed in this app session.")
    upload = st.file_uploader("Choose CSV", type=["csv"])
    if upload:
        try:
            batch = pd.read_csv(upload)
            if "url" not in batch.columns:
                st.error("The CSV must include a `url` column.")
            elif len(batch) > 5000:
                st.error("Please upload at most 5,000 rows at a time.")
            else:
                batch = batch.dropna(subset=["url"]).copy()
                url_values = batch.url.astype(str)
                valid_mask = url_values.map(validate_url)
                batch["valid_url"] = valid_mask
                batch["phishing_score"] = pd.NA
                batch["model_label"] = "invalid URL"
                if valid_mask.any():
                    scores = model.predict_proba(feature_frame(url_values[valid_mask]))[:, 1]
                    batch.loc[valid_mask, "phishing_score"] = scores.round(4)
                    batch.loc[valid_mask, "model_label"] = pd.Series(scores >= 0.5, index=batch.index[valid_mask]).map({False: "lower score", True: "suspicious pattern"})
                batch["heuristic_score"] = url_values.map(lambda value: heuristic_assessment(value)["score"])
                batch["heuristic_signals"] = url_values.map(lambda value: "; ".join(heuristic_assessment(value)["signals"]))
                st.dataframe(batch, use_container_width=True)
                st.download_button("Download results", batch.to_csv(index=False), "phishing_scan_results.csv", "text/csv")
        except (ValueError, pd.errors.ParserError) as exc:
            st.error(f"Could not read this CSV: {exc}")

with about_tab:
    st.subheader("04 / Field notes and methodology")
    st.markdown("""
    1. **Data:** `src/data.py` supplies an offline starter set of illustrative URLs, or reads `data/processed/url_examples.csv` if present.
    2. **Features:** `src/features.py` extracts URL signals locally. Optional live reputation and cloaking checks contact external services only after consent.
    3. **Training:** `src/train_model.py` compares tree classifiers and saves a model and metrics.
    4. **App:** the Cloaking Lab compares two bounded live responses; URL review and CSV checks process URL strings locally.

    For a real study, replace the starter examples with a properly licensed, dated, diverse dataset; deduplicate by domain; split by domain and time; and evaluate false positives and false negatives on a genuinely held-out set. Dataset label 0 means legitimate and 1 means phishing.
    """)
    metrics_path = ROOT / "reports" / "model_metrics.csv"
    if metrics_path.exists():
        st.dataframe(pd.read_csv(metrics_path), use_container_width=True)
