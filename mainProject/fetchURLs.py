import requests


HEADERS = {"Auth-Key": "4dbeead5e764d58998ba5b4c336f9211b3fec08bf27c5d42"}
# URLhaus
hausResponse = requests.get(
    "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/",
    headers=HEADERS
)

# ThreatFox
foxResponse = requests.post(
    "https://threatfox-api.abuse.ch/api/v1/",
    headers=HEADERS,
    json={"query": "get_iocs", "days": 7}
)