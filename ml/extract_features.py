from collections import defaultdict
from datetime import datetime
from getpass import getpass
from ipaddress import ip_address
from opensearchpy import OpenSearch

client = OpenSearch(
    hosts=[{"host": "127.0.0.1", "port": 9200}],
    http_auth=("admin", getpass("Indexer password: ")),
    use_ssl=True,
    verify_certs=True,
    ca_certs="/etc/wazuh-indexer/certs/root-ca.pem",
    ssl_assert_hostname=False,
)

query = {
    "size": 500,
    "query": {
        "bool": {
            "filter": [
                {"term": {"data.win.system.eventID": "4625"}},
                {"range": {"timestamp": {"gte": "now-7d"}}}
            ]
        }
    },
    "sort": [{"timestamp": {"order": "asc"}}]
}

response = client.search(index="wazuh-alerts-*", body=query)
hits = response["hits"]["hits"]

windows = defaultdict(list)
seen = set()

for hit in hits:
    event = hit["_source"]
    win = event.get("data", {}).get("win", {})
    system = win.get("system", {})
    details = win.get("eventdata", {})

    agent = event.get("agent", {}).get("id", "unknown")
    record_id = system.get("eventRecordID")

    # Avoid counting identical Windows event records twice
    record_key = (agent, str(record_id or hit["_id"]))
    if record_key in seen:
        continue
    seen.add(record_key)

    timestamp = datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    )

    window_start = timestamp.replace(
        minute=(timestamp.minute // 5) * 5,
        second=0,
        microsecond=0
    )

    source_ip = details.get("ipAddress") or "unknown"

    key = (agent, source_ip, window_start)
    windows[key].append(details)

print(f"\nRetrieved {len(hits)} records")
print(f"Generated {len(windows)} feature windows\n")

for (agent, source_ip, window), events in sorted(windows.items()):

    accounts = {
        e["targetUserName"]
        for e in events
        if e.get("targetUserName")
    }

    try:
        is_loopback = int(ip_address(source_ip).is_loopback)
    except ValueError:
        is_loopback = 0

    features = {
        "failed_attempts": len(events),
        "unique_accounts": len(accounts),
        "attempt_rate": round(len(events) / 5, 3),
        "is_loopback": is_loopback,
        "interactive_logons": sum(
            e.get("logonType") == "2" for e in events
        )
    }

    print(f"Agent: {agent}")
    print(f"Source: {source_ip}")
    print(f"Window: {window}")
    print(f"Features: {features}")
    print("-" * 50)

if len(hits) == 500:
    print("WARNING: Query limit reached; results may be incomplete.")
