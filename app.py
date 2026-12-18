"""Streamlit dashboard for educational phishing URL screening."""

from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

from src.features import brand_impersonation, feature_frame, validate_url

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "phishing_url_model.joblib"

st.set_page_config(page_title="PhishGuard | URL checker", page_icon="🛡️", layout="wide")
st.title("🛡️ PhishGuard")
st.caption("A local, educational phishing URL screening project")
st.warning("This demo is not a security product. Its bundled training examples are small and illustrative. Do not rely on its label to decide whether a link is safe.")

if not MODEL_PATH.exists():
    st.info("Train the starter model first: `python src/train_model.py`")
    st.stop()

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

model = load_model()
single_tab, batch_tab, about_tab = st.tabs(["Check a URL", "Batch CSV", "How it works"])

with single_tab:
    st.subheader("Inspect a link without opening it")
    url = st.text_input("URL", placeholder="https://example.com/sign-in")
    if st.button("Analyze URL", type="primary"):
        if not url.strip() or not validate_url(url):
            st.error("Enter a URL with a valid-looking hostname, such as example.com.")
        else:
            probability = float(model.predict_proba(feature_frame([url]))[0, 1])
            left, right = st.columns(2)
            left.metric("Model phishing score", f"{probability:.0%}")
            if probability >= 0.5:
                right.error("Suspicious pattern")
            else:
                right.success("Fewer suspicious patterns detected")
            st.progress(probability)
            signals = brand_impersonation(url)
            st.markdown("**Explainable signals**")
            if signals:
                for signal in signals:
                    st.warning(signal)
            else:
                st.info("No protected-brand mismatch or encoded hostname was detected. This does not prove the URL is safe.")
            st.caption("This is a model score, not a calibrated probability or proof of safety. Check the hostname carefully and use your organization's security tools.")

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
                scores = model.predict_proba(feature_frame(batch.url.astype(str)))[:, 1]
                batch["phishing_score"] = scores.round(4)
                batch["model_label"] = (scores >= 0.5).astype(int).map({0: "lower score", 1: "suspicious pattern"})
                batch["explainable_signals"] = batch.url.astype(str).map(lambda value: "; ".join(brand_impersonation(value)))
                st.dataframe(batch, use_container_width=True)
                st.download_button("Download results", batch.to_csv(index=False), "phishing_scan_results.csv", "text/csv")
        except (ValueError, pd.errors.ParserError) as exc:
            st.error(f"Could not read this CSV: {exc}")

with about_tab:
    st.subheader("Project workflow")
    st.markdown("""
    1. **Data:** `src/data.py` supplies an offline starter set of illustrative URLs, or reads `data/processed/url_examples.csv` if present.
    2. **Features:** `src/features.py` extracts URL shape signals only. It never visits submitted sites.
    3. **Training:** `src/train_model.py` compares tree classifiers and saves a model and metrics.
    4. **App:** this dashboard scores a single URL or a CSV locally.

    For a real study, replace the starter examples with a properly licensed, dated, diverse dataset; deduplicate by domain; split by domain and time; and evaluate false positives and false negatives on a genuinely held-out set. Dataset label 0 means legitimate and 1 means phishing.
    """)
    metrics_path = ROOT / "reports" / "model_metrics.csv"
    if metrics_path.exists():
        st.dataframe(pd.read_csv(metrics_path), use_container_width=True)
