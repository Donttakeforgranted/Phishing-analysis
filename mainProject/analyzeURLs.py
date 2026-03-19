import pandas as pd
import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import KMeans

# ── LOAD DATA ─────────────────────────────────────────────────────────────────
def load_data():
    df = pd.read_csv("combined_urls.csv", parse_dates=["date_added"])
    return df


# ── FINDING 1: Threat-type distribution ───────────────────────────────────────
def finding1_threat_distribution(df):
    counts = df["threat"].value_counts().head(10)
    total  = len(df)
    top    = counts.idxmax()
    top_pct = counts.max() / total * 100
    summary = (
        f"The most common threat type is '{top}', making up {top_pct:.1f}% "
        f"of all {total} reported URLs. The top 10 threat types account for "
        f"{counts.sum() / total * 100:.1f}% of the dataset."
    )
    return {"counts": counts, "summary": summary}


# ── FINDING 2: Arrival rate over time ─────────────────────────────────────────
def finding2_arrival_rate(df):
    time_df = df.dropna(subset=["date_added"]).copy()
    time_df["date"] = pd.to_datetime(time_df["date_added"]).dt.date
    daily = (
        time_df.groupby(["date", "source"])
        .size()
        .reset_index(name="count")
    )
    peak_row = daily.loc[daily["count"].idxmax()]
    summary = (
        f"URL submission peaked on {peak_row['date']} with {peak_row['count']} URLs "
        f"reported from {peak_row['source']}. "
        f"The average daily submission rate across both sources is "
        f"{daily['count'].mean():.1f} URLs/day."
    )
    return {"daily": daily, "summary": summary}


# ── FINDING 3: Cross-source overlap ───────────────────────────────────────────
def finding3_overlap(df):
    haus_urls = set(df[df["source"] == "urlhaus"]["url"].dropna())
    fox_urls  = set(df[df["source"] == "threatfox"]["url"].dropna())
    overlap   = haus_urls & fox_urls

    pct_haus = len(overlap) / len(haus_urls) * 100 if haus_urls else 0
    pct_fox  = len(overlap) / len(fox_urls)  * 100 if fox_urls  else 0

    sizes  = [len(haus_urls) - len(overlap), len(fox_urls) - len(overlap), len(overlap)]
    labels = ["URLhaus only", "ThreatFox only", "Both"]

    summary = (
        f"Out of {len(haus_urls)} URLhaus URLs and {len(fox_urls)} ThreatFox URLs, "
        f"only {len(overlap)} appeared in both feeds ({pct_haus:.1f}% of URLhaus, "
        f"{pct_fox:.1f}% of ThreatFox). The low overlap suggests the two sources "
        f"track largely distinct infrastructure."
    )
    return {"sizes": sizes, "labels": labels, "summary": summary}


# ── FINDING 4: Structural URL clustering ──────────────────────────────────────
def finding4_clustering(df, n_clusters=6):
    def extract_path(url):
        try:
            return re.sub(r"https?://[^/]+", "", str(url)).strip() or "/"
        except Exception:
            return "/"

    url_df = df.dropna(subset=["url"]).copy()
    paths  = url_df["url"].apply(extract_path).tolist()

    vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=3000)
    X  = vectorizer.fit_transform(paths)
    km = KMeans(n_clusters=n_clusters, random_state=42, n_init=10)

    url_df = url_df.copy()
    url_df["cluster"] = km.fit_predict(X)

    cluster_sizes = url_df["cluster"].value_counts().sort_index()

    # top 3 example URLs per cluster
    examples = {
        cid: url_df[url_df["cluster"] == cid]["url"].head(3).tolist()
        for cid in range(n_clusters)
    }

    summary = (
        f"K-Means clustering (k={n_clusters}) grouped URLs by structural similarity. "
        f"The largest cluster contains {cluster_sizes.max()} URLs, suggesting a dominant "
        f"campaign pattern. Clusters were formed using character n-gram TF-IDF on URL paths."
    )
    return {"cluster_sizes": cluster_sizes, "examples": examples, "url_df": url_df, "summary": summary}


# # ── RUN ALL & PRINT SUMMARIES ─────────────────────────────────────────────────
# if __name__ == "__main__":
#     df = load_data()

#     f1 = finding1_threat_distribution(df)
#     f2 = finding2_arrival_rate(df)
#     f3 = finding3_overlap(df)
#     f4 = finding4_clustering(df)

#     print("Finding 1:", f1["summary"])
#     print("Finding 2:", f2["summary"])
#     print("Finding 3:", f3["summary"])
#     print("Finding 4:", f4["summary"])
