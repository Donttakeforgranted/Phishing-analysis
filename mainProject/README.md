# Phishing URL Intelligence

A threat intelligence tool that collects, normalizes, and analyzes malicious URLs from two open threat feeds — **URLhaus** and **ThreatFox** — and presents findings in an interactive Streamlit dashboard.

---

## What It Does

1. **Fetches** live malicious URL data from the URLhaus and ThreatFox APIs
2. **Normalizes** the data from both sources into a single consistent dataset
3. **Exports** the combined dataset to a CSV file
4. **Analyzes** the data across four findings:
   - Threat-type distribution across both feeds
   - URL arrival rate over time (daily submission trends)
   - Cross-source overlap (same URLs appearing in both feeds)
   - Structural clustering of URLs by lexical similarity
5. **Displays** all findings with charts and written summaries in a browser-based dashboard

---

## File Structure

| File | Purpose |
|---|---|
| `settings.py` | Stores the API Auth-Key used by both feeds |
| `fetchURLs.py` | Sends requests to URLhaus and ThreatFox APIs |
| `normalizeURLs.py` | Parses and normalizes both API responses into a unified schema |
| `exportCSV.py` | Exports the normalized dataset to `combined_urls.csv` |
| `analyzeURLs.py` | Computes all 4 findings and returns data + written summaries |
| `app.py` | Streamlit dashboard that displays the analysis |

---

## Required Libraries

Install all dependencies with:

```
pip install requests pandas scikit-learn streamlit openpyxl
```

| Library | Used For |
|---|---|
| `requests` | Fetching data from URLhaus and ThreatFox APIs |
| `pandas` | Normalizing, merging, exporting, and charting data |
| `scikit-learn` | TF-IDF vectorization and KMeans clustering (Finding 4) |
| `streamlit` | Browser-based interactive dashboard |
| `openpyxl` | Required by pandas for Excel-related format handling |

---

## How to Run

Make sure all files are in the same folder, then run:

```
python -m streamlit run app.py
```

And wait for a bit for the script to fetch the urls.
This will open the dashboard automatically in your browser. No other commands are needed — `app.py` calls all other modules internally.

---

## Notes

- You need a free **Auth-Key** from [https://auth.abuse.ch](https://auth.abuse.ch) to access the APIs. Place it in `settings.py`.
- Do not click, visit, or browse any of the URLs in the dataset — treat them as live malicious infrastructure.
- The CSV export (`combined_urls.csv`) must exist in the same folder before running the app. Run `exportCSV.py` once to generate it if it doesn't exist.
