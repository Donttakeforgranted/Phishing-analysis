from normalizeURLs import build_combined

combined = build_combined()
combined.to_csv("combined_urls.csv", index=False)

print(f"Saved {len(combined)} rows to combined_urls.csv")
