import pandas as pd
from fetchURLs import hausResponse, foxResponse

# ── 1. PARSE URLHAUS ──────────────────────────────────────────────────────────
def parse_urlhaus(response):
    raw = response.json()
    rows = []
    for entry in raw.get("urls", []):
        rows.append({
            "url":        entry.get("url"),
            "host":       entry.get("host"),
            "ip":         entry.get("url_info", {}).get("ip_address")
                          if isinstance(entry.get("url_info"), dict) else None,
            "status":     entry.get("url_status"),
            "threat":     entry.get("threat"),
            "tags":       ", ".join(entry.get("tags") or []),
            "date_added": entry.get("date_added"),
            "source":     "urlhaus",
        })
    return pd.DataFrame(rows)


# ── 2. PARSE THREATFOX ────────────────────────────────────────────────────────
def parse_threatfox(response):
    raw = response.json()
    rows = []
    for entry in raw.get("data", []):
        if entry.get("ioc_type") not in ("url", "domain"):
            continue
        ioc = entry.get("ioc", "")
        rows.append({
            "url":        ioc,
            "host":       ioc.split("/")[2] if ioc.startswith("http") else ioc.split("/")[0],
            "ip":         None,
            "status":     "online",
            "threat":     entry.get("threat_type"),
            "tags":       ", ".join(entry.get("tags") or []),
            "date_added": entry.get("first_seen"),
            "source":     "threatfox",
        })
    return pd.DataFrame(rows)


# ── 3. NORMALIZE ──────────────────────────────────────────────────────────────
def normalize(df):
    # consistent column order
    df = df[["url", "host", "ip", "status", "threat", "tags", "date_added", "source"]]

    # lowercase status and threat for consistency
    df["status"] = df["status"].str.lower().str.strip()
    df["threat"] = df["threat"].str.lower().str.strip()

    # parse dates uniformly
    df["date_added"] = pd.to_datetime(df["date_added"], errors="coerce", utc=True)

    # drop rows with no URL
    df = df.dropna(subset=["url"])
    df = df[df["url"].str.strip() != ""]

    return df


# ── 4. MERGE & DEDUPLICATE ────────────────────────────────────────────────────
def build_combined():
    haus_df = normalize(parse_urlhaus(hausResponse))
    fox_df  = normalize(parse_threatfox(foxResponse))

    combined = pd.concat([haus_df, fox_df], ignore_index=True)
    combined = combined.drop_duplicates(subset="url")
    combined = combined.reset_index(drop=True)

    return combined


if __name__ == "__main__":
    combined = build_combined()
    print(f"Total unique URLs: {len(combined)}")
    print(f"URLhaus:   {(combined['source'] == 'urlhaus').sum()}")
    print(f"ThreatFox: {(combined['source'] == 'threatfox').sum()}")
    print(f"Date range: {combined['date_added'].min()} → {combined['date_added'].max()}")
    print("\nSample:")
    print(combined.head(10).to_string())
