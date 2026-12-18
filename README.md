# PhishGuard: phishing website URL detection

PhishGuard is a beginner-friendly machine-learning project that screens URL strings for suspicious patterns. It includes an offline training pipeline, a Streamlit dashboard for one-at-a-time and CSV checks, evaluation output, and guidance for improving the dataset.

## Added innovation: explainable brand impersonation shield

PhishGuard now checks whether a protected brand appears in a hostname that is not actually beneath that brand's official domain. It also detects close spellings and encoded internationalized hostnames, then displays a plain-language reason in both app versions. This makes the output easier to review than a score alone. The built-in brand list is intentionally small and illustrative; it can produce false positives and is not an authoritative brand registry.

## Heuristic signal ledger

Each scan now includes a 0–100 rule-based caution score with point-by-point reasons. Signals include deceptive user-info before `@`, IP-address hosts, punycode, brand mismatches, URL shorteners, redirect parameters with nested destinations, long or deeply nested hostnames, unusual digit patterns, high-entropy host labels, sensitive-action wording, explicit ports, and direct executable-file URLs. HTTP adds only a small weight because HTTP alone is not evidence of phishing. The score is a transparent ranking aid, not a probability, reputation check, or safe/unsafe verdict.

## Optional live reputation check

The Streamlit single-URL view can make an opt-in live lookup against PhishTank. The checkbox explains that the **entire URL**, including path and query string, is sent to PhishTank; the lookup runs only when the user checks that option and clicks Analyze. The standalone HTML page and CSV batch scan remain local. A URL not found in PhishTank is unknown, not safe. PhishTank's downloadable database is updated hourly, and its direct API is rate-limited; an application key is optional, but can improve request limits. Register an application key through [PhishTank Developer Information](https://www.phishtank.org/developer_info.php), then set the `PHISHTANK_APP_KEY` environment variable. The app never submits URLs as phishing reports.

For PowerShell, set the key only in the terminal session that launches Streamlit:

```powershell
$env:PHISHTANK_APP_KEY = "your-application-key"
.\.venv\Scripts\streamlit.exe run app.py
```

> **Educational demo only.** The bundled examples are hand-picked and intentionally tiny. The resulting model is not a reliable security control, does not verify live website content or reputation, and must not be used to declare a URL safe.

## Dual-persona cloaking comparison

The Streamlit dashboard can optionally request the same URL twice: once with a browser-like User-Agent and once with a clearly labeled simulated crawler User-Agent. It compares HTTP status, response title, redirect destination, and visible-text similarity. A difference is only a review signal; localization, A/B tests, caching, and security filters can also cause different responses. The simulated identity is not Googlebot, and this check cannot prove cloaking.

This feature is off unless selected. When enabled, it sends two GET requests containing the full URL (including its query string) to the target, which sees the scanner's network address. Requests are limited to public domain names over standard HTTP/S ports, DNS results are checked and pinned, redirects are not followed, and page scripts are not executed. Response reads are capped. The standalone HTML dashboard does not include this live network check.

## QR and redirect checker

The Streamlit app can decode QR codes from PNG, JPEG, WebP, or BMP images locally. It supports files up to 5 MB and 20 megapixels. For a decoded web URL, the user can opt in to trace redirects one request at a time. Each destination is validated before contact, requests use the same pinned-public-DNS safeguards as the Cloaking Lab, and tracing stops after six requests. It displays the host and status at each step instead of opening the destination in a browser. A redirect chain is a route summary, not a verdict.

Live tracing sends the full URL at each hop to the corresponding host, which sees the scanner's network address. GET requests can cause site-side effects. The feature is off until the user agrees and selects **Trace redirects**. OpenCV is included in requirements for QR decoding; run the installation command below after adding dependencies.

## Run it

### Open PhishGuard as a taskbar app (Windows)

Install the project packages once, then double-click PhishGuard.lnk in the project folder. It starts Streamlit in the background and opens a separate Edge or Chrome app window. To keep it on the taskbar, right-click PhishGuard.lnk, choose **Show more options**, then **Pin to taskbar**. Close the app window to stop the server it started.

PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe src\train_model.py
.\.venv\Scripts\streamlit.exe run app.py
```

Open the local address printed by Streamlit. If `.venv` is missing, create it with `python -m venv .venv` first. You can also run `python` and `streamlit` directly if installed in your active environment.

For a no-install standalone version, open `PhishGuard.html` directly in a browser. It works without localhost, but uses transparent URL heuristics rather than the trained machine-learning model.

Training is offline by default. It reads the bundled examples in `src/data.py`. To provide your own dataset, create `data/processed/url_examples.csv` with columns `url,label`, where `label` is `0` for legitimate and `1` for phishing. Use licensed data and keep source, collection date, and label provenance with your research notes. Retrain after changing the CSV.

## Project layout

```text
app.py                  Streamlit single URL and batch CSV dashboard
src/cloaking.py         Opt-in, bounded two-persona HTTP comparison
src/redirects.py        Opt-in, bounded redirect tracing
src/features.py         URL-only feature extraction and input checks
src/data.py             Small illustrative starter dataset
src/train_model.py      Training, held-out evaluation, saved model
data/processed/         Optional user-supplied CSV dataset
models/                 Trained model artifact
reports/                Metrics CSV and training summary
```

## Workflow and limitations

The model and heuristic ledger inspect URL structure, including length, hostname labels, punctuation, HTTPS presence, IP literals, brand mismatch, and signal counts; those steps do not contact the URL. QR decoding is also local. Optional PhishTank, dual-persona, and redirect checks contact external services only after the user opts in. The live checks do not render pages or execute scripts. The training script uses a stratified random split to report accuracy, precision, recall, F1, and ROC-AUC, then retrains the selected estimator on all examples for the app.

That random split is only a code demonstration. Near-duplicate patterns can occur across the split, and the starter set is not representative of real phishing campaigns. For meaningful research, use a larger dated dataset with clear provenance; split by registrable domain and time; compare against simple baselines; inspect false positives and false negatives; and validate on a later independent sample. A model score is not a calibrated probability, and attackers can change URLs to evade static features.

## Dependencies

Python 3.10 or newer is recommended. Dependencies are listed in `requirements.txt`.
