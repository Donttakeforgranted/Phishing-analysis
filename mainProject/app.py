import fetchURLs       # triggers the API calls
import normalizeURLs   # normalizes the data
import exportCSV       # writes combined_urls.csv
import streamlit as st
import pandas as pd
from analyzeURLs import (
    load_data,
    finding1_threat_distribution,
    finding2_arrival_rate,
    finding3_overlap,
    finding4_clustering,
)

# ── PAGE CONFIG ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Phishing URL Intelligence",
    page_icon="🎣",
    layout="wide",
)

# ── THEME ─────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Rajdhani', sans-serif;
        background-color: #0a0e17;
        color: #c9d1d9;
    }
    h1, h2, h3 { font-family: 'Share Tech Mono', monospace; }

    .stApp { background-color: #0a0e17; }

    section[data-testid="stSidebar"] {
        background-color: #0d1117;
        border-right: 1px solid #1f2937;
    }

    div[data-testid="metric-container"] {
        background: #0d1117;
        border: 1px solid #1f6feb;
        border-radius: 8px;
        padding: 12px 16px;
    }

    .find-header {
        font-family: 'Share Tech Mono', monospace;
        font-size: 1.1rem;
        color: #58a6ff;
        border-left: 3px solid #1f6feb;
        padding-left: 10px;
        margin-top: 1.5rem;
        margin-bottom: 0.5rem;
    }

    .summary-box {
        background: #0d1117;
        border: 1px solid #21262d;
        border-left: 3px solid #3fb950;
        border-radius: 6px;
        padding: 12px 16px;
        font-size: 0.95rem;
        line-height: 1.6;
        color: #8b949e;
        margin-bottom: 1rem;
    }

    hr { border-color: #21262d; }
</style>
""", unsafe_allow_html=True)


# ── LOAD & CACHE ──────────────────────────────────────────────────────────────
@st.cache_data
def get_data():
    return load_data()

@st.cache_data
def get_findings(_df):
    f1 = finding1_threat_distribution(_df)
    f2 = finding2_arrival_rate(_df)
    f3 = finding3_overlap(_df)
    f4 = finding4_clustering(_df)
    return f1, f2, f3, f4

df           = get_data()
f1, f2, f3, f4 = get_findings(df)

# ── SIDEBAR ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🎣 Phishing Intel")
    st.markdown("---")
    st.markdown("**Sources**")
    st.markdown("- URLhaus (abuse.ch)")
    st.markdown("- ThreatFox (abuse.ch)")
    st.markdown("---")
    st.markdown("**Dataset**")
    st.metric("Total URLs",  len(df))
    st.metric("URLhaus",     int((df["source"] == "urlhaus").sum()))
    st.metric("ThreatFox",   int((df["source"] == "threatfox").sum()))
    st.markdown("---")
    st.markdown("**Date Range**")
    st.caption(f"{df['date_added'].min().date()} → {df['date_added'].max().date()}")

# ── HEADER ────────────────────────────────────────────────────────────────────
st.markdown("# 🎣 Phishing URL Intelligence Report")
st.markdown("Analysis of malicious URLs collected from **URLhaus** and **ThreatFox** threat feeds.")
st.markdown("---")

# ── TOP METRICS ───────────────────────────────────────────────────────────────
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Unique URLs",   len(df))
c2.metric("Unique Hosts",        df["host"].nunique())
c3.metric("Unique Threat Types", df["threat"].nunique())
c4.metric("Days Covered",        (df["date_added"].max() - df["date_added"].min()).days)
st.markdown("---")

# ── FINDING 1 ─────────────────────────────────────────────────────────────────
st.markdown('<p class="find-header">Finding 1 — Threat-Type Distribution</p>', unsafe_allow_html=True)
st.markdown(f'<div class="summary-box">{f1["summary"]}</div>', unsafe_allow_html=True)

counts = f1["counts"]
st.bar_chart(counts)

st.markdown("---")

# ── FINDING 2 ─────────────────────────────────────────────────────────────────
st.markdown('<p class="find-header">Finding 2 — URL Arrival Rate Over Time</p>', unsafe_allow_html=True)
st.markdown(f'<div class="summary-box">{f2["summary"]}</div>', unsafe_allow_html=True)

daily = f2["daily"].copy()
daily["date"] = pd.to_datetime(daily["date"])
daily_pivot = daily.pivot(index="date", columns="source", values="count").fillna(0)
st.line_chart(daily_pivot)

st.markdown("---")

# ── FINDING 3 ─────────────────────────────────────────────────────────────────
st.markdown('<p class="find-header">Finding 3 — Cross-Source Overlap</p>', unsafe_allow_html=True)
st.markdown(f'<div class="summary-box">{f3["summary"]}</div>', unsafe_allow_html=True)

col_a, col_b = st.columns([1, 1])
with col_a:
    overlap_series = pd.Series(f3["sizes"], index=f3["labels"])
    st.bar_chart(overlap_series)

with col_b:
    overlap_table = pd.DataFrame({
        "Feed":      ["URLhaus only", "ThreatFox only", "Both feeds"],
        "URL Count": f3["sizes"],
    })
    st.dataframe(overlap_table, use_container_width=True, hide_index=True)

st.markdown("---")

# ── FINDING 4 ─────────────────────────────────────────────────────────────────
st.markdown('<p class="find-header">Finding 4 — Structural URL Clustering</p>', unsafe_allow_html=True)
st.markdown(f'<div class="summary-box">{f4["summary"]}</div>', unsafe_allow_html=True)

col_c, col_d = st.columns([1, 1])
with col_c:
    cs = f4["cluster_sizes"].rename(index=lambda x: f"Cluster {x}")
    st.bar_chart(cs)

with col_d:
    st.markdown("**Sample URLs per cluster**")
    for cid, examples in f4["examples"].items():
        with st.expander(f"Cluster {cid}  ({f4['cluster_sizes'][cid]} URLs)"):
            for url in examples:
                st.code(url, language=None)

st.markdown("---")

# ── RAW DATA ──────────────────────────────────────────────────────────────────
with st.expander("📋 View Raw Combined Dataset"):
    st.dataframe(df, use_container_width=True)