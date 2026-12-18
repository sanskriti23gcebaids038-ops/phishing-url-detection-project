"""Streamlit dashboard for educational phishing URL screening."""

from pathlib import Path
from datetime import datetime, timezone
import os
from urllib.parse import urlsplit

import joblib
import pandas as pd
import streamlit as st
from PIL import Image

from src.features import feature_frame, heuristic_assessment, validate_url
from src.reputation import ReputationLookupError, lookup_phishtank
from src.cloaking import CloakingScanError, scan_two_personas
from src.redirects import RedirectScanError, trace_redirects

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
/* Keep the interface compact and easy to present as a student project. */
:root{--paper:#f4f6f8;--white:#fff;--blue:#2563eb;--lime:#dbeafe;--line:#d3dae4;--ink:#1f2937;--muted:#667085}
.stApp{background:var(--paper);background-image:none}
[data-testid="stMainBlockContainer"]{max-width:1100px;padding-top:1.2rem}
h1,h2,h3{font-family:Arial,Helvetica,sans-serif!important;letter-spacing:-.02em!important}
.field-head{display:block;padding:0 0 12px;margin:0 0 12px;border-bottom:1px solid var(--line)}
.field-kicker{font-size:10px;letter-spacing:1px}
.field-title{font:700 34px/1.1 Arial,Helvetica,sans-serif;letter-spacing:-1px;margin:6px 0}
.field-copy{font-size:14px;max-width:none}
.field-stamp{display:none}
.lab-card{padding:12px 15px;margin:4px 0 12px;box-shadow:none;border-radius:8px}
.persona{padding:12px;min-height:84px;border-radius:8px;background:#f0f5ff}
.persona-alt{background:#f1f8e8}
.persona-label{font:700 10px Arial,Helvetica,sans-serif;letter-spacing:.5px}
.persona-copy{font:13px/1.45 Arial,Helvetica,sans-serif;margin-top:6px}
div[data-testid="stAlert"],[data-testid="stMetric"]{box-shadow:none;border-radius:8px}
[data-testid="stMetric"]{padding:12px}
button[kind="primary"],[data-testid="stDownloadButton"] button{border-radius:6px!important;box-shadow:none!important;font:600 14px Arial,Helvetica,sans-serif!important}
[data-testid="stTextInput"] input{border-radius:6px}
[data-testid="stTabs"] [role="tab"]{font:600 13px Arial,Helvetica,sans-serif}
</style>
<div class="field-head"><div class="field-kicker">STUDENT PROJECT / CYBERSECURITY</div><div class="field-title">PhishGuard</div><div class="field-copy">Check suspicious URLs with simple heuristics, a machine-learning score, and optional live tools.</div></div>
""", unsafe_allow_html=True)
if not MODEL_PATH.exists():
    st.info("Train the starter model first: `python src/train_model.py`")
    st.stop()

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

model = load_model()
single_tab, cloak_tab, qr_tab, batch_tab, about_tab = st.tabs(["URL check", "Cloaking lab", "QR & redirect sandbox", "Batch CSV", "About"])

with single_tab:
    st.subheader("Check a URL")
    url = st.text_input("URL", placeholder="https://example.com/sign-in")
    share_with_phishtank = st.checkbox(
        "Send the full URL to PhishTank for a live reputation check",
        help="This sends the complete URL, including its path and query string, to PhishTank. Leave unchecked to keep the URL on this machine.",
    )
    st.caption("Optional: sends the full URL to PhishTank.")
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
    st.caption("Compares two limited responses. The crawler identity is simulated, not Googlebot.")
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
    st.caption("This sends the full URL twice to the site. Differences can also come from localization, tests, or security filters.")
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
    st.subheader("Analyze a CSV of URLs")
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

with qr_tab:
    st.subheader("Quishing (QR) and redirect sandbox")
    st.caption("Decode a QR image locally, then optionally trace its web redirects.")
    qr_file = st.file_uploader(
        "Upload QR image",
        type=["png", "jpg", "jpeg", "webp", "bmp"],
        help="Images up to 5 MB and 20 megapixels are supported. QR decoding is local.",
        key="qr_upload",
    )
    decoded_values = []
    decoder_available = True
    if qr_file:
        image_bytes = qr_file.getvalue()
        if len(image_bytes) > 5 * 1024 * 1024:
            st.error("Image is larger than 5 MB.")
        else:
            try:
                import cv2
                import numpy as np
            except ImportError:
                cv2 = None
                np = None
                decoder_available = False
                st.error("QR decoding needs OpenCV. Install project packages with: python -m pip install -r requirements.txt")
            if cv2 is not None:
                try:
                    with Image.open(qr_file) as image:
                        if image.width * image.height > 20_000_000:
                            st.error("Image is larger than 20 megapixels.")
                        else:
                            decoded_image = cv2.cvtColor(np.asarray(image.convert("RGB")), cv2.COLOR_RGB2BGR)
                            detector = cv2.QRCodeDetector()
                            try:
                                found, values, _, _ = detector.detectAndDecodeMulti(decoded_image)
                                if found:
                                    decoded_values = [value.strip() for value in values if value and value.strip()]
                            except (cv2.error, ValueError):
                                pass
                            if not decoded_values:
                                value, _, _ = detector.detectAndDecode(decoded_image)
                                if value and value.strip():
                                    decoded_values = [value.strip()]
                except Exception as exc:
                    st.error(f"Could not read this image: {exc}")

    selected_qr = ""
    if decoded_values:
        st.success(f"Decoded {len(decoded_values)} QR code{'s' if len(decoded_values) != 1 else ''}.")
        selected_qr = st.selectbox("Decoded content", decoded_values)
        st.code(selected_qr, language=None)
        if validate_url(selected_qr) and st.button("Use decoded URL", key="use_decoded_url"):
            st.session_state["redirect_url"] = selected_qr
        if not validate_url(selected_qr):
            st.info("This QR code does not contain a supported HTTP(S) URL.")
    elif qr_file and decoder_available and len(qr_file.getvalue()) <= 5 * 1024 * 1024:
        st.info("No QR code was found. Try a sharper image with the full code visible.")

    redirect_url = st.text_input(
        "URL to trace",
        value=selected_qr if validate_url(selected_qr) else "",
        placeholder="https://example.com/link",
        key="redirect_url",
    )
    if st.session_state.get("_redirect_consent_url") != redirect_url:
        st.session_state["redirect_consent"] = False
        st.session_state["_redirect_consent_url"] = redirect_url
    consent_redirect = st.checkbox(
        "I agree to send live requests to this URL and its redirect destinations.",
        help="Each hop sends a GET request with the full URL to that host. The host sees the scanner's network address. Private/reserved hosts are blocked; tracing stops after six hops.",
        key="redirect_consent",
    )
    if consent_redirect:
        st.session_state["_redirect_consent_url"] = redirect_url
    st.caption("A redirect is not automatically malicious. This shows the route only; it is not a safety verdict.")
    if st.button("Trace redirects", type="primary", disabled=not consent_redirect):
        if not validate_url(redirect_url.strip()):
            st.error("Enter a valid HTTP(S) URL.")
        else:
            with st.spinner("Checking the redirect chain…"):
                try:
                    trace = trace_redirects(redirect_url.strip())
                    rows = []
                    for index, hop in enumerate(trace["hops"], start=1):
                        source_host = urlsplit(hop["url"]).hostname or ""
                        target_host = urlsplit(hop["location"]).hostname if hop["location"] else ""
                        rows.append({"Hop": index, "Host": source_host, "Status": hop["status"], "Next host": target_host or "—"})
                    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
                    final_host = urlsplit(trace["final_url"]).hostname or trace["final_url"]
                    st.metric("Final host", final_host)
                    if not trace["complete"]:
                        st.warning("Stopped after the six-hop limit.")
                    elif len(trace["hops"]) > 1:
                        st.info(f"Found {len(trace['hops']) - 1} redirect(s).")
                    else:
                        st.success("No redirect was detected.")
                except RedirectScanError as exc:
                    st.warning(str(exc))

with about_tab:
    st.subheader("About this project")
    st.markdown("""
    1. **Data:** `src/data.py` supplies an offline starter set of illustrative URLs, or reads `data/processed/url_examples.csv` if present.
    2. **Features:** URL signals and QR decoding run locally. Reputation, cloaking, and redirect checks use live requests only after consent.
    3. **Training:** `src/train_model.py` compares tree classifiers and saves a model and metrics.
    4. **App:** URL and CSV checks run locally. Optional live tools compare responses, check reputation, and trace redirects.

    For a real study, replace the starter examples with a properly licensed, dated, diverse dataset; deduplicate by domain; split by domain and time; and evaluate false positives and false negatives on a genuinely held-out set. Dataset label 0 means legitimate and 1 means phishing.
    """)
    metrics_path = ROOT / "reports" / "model_metrics.csv"
    if metrics_path.exists():
        st.dataframe(pd.read_csv(metrics_path), use_container_width=True)
