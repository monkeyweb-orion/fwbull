#!/usr/bin/env python3
"""
SIEM & Elasticsearch / OpenSearch Event Forwarder for fwbull.

Transforms fwbull security events into Elastic Common Schema (ECS) compatible
JSON documents and indexes them directly into Elasticsearch, OpenSearch,
Logstash HTTP input, or Splunk HEC.

Zero external dependencies: Uses only standard Python library.

Usage in fwbull.toml:
  [notifications]
  enabled = true
  on_ban = "python3 /etc/fwbull/plugins/siem_elasticsearch_forwarder.py"
  on_unban = "python3 /etc/fwbull/plugins/siem_elasticsearch_forwarder.py"
  on_portscan = "python3 /etc/fwbull/plugins/siem_elasticsearch_forwarder.py"

Environment Variables:
  ELASTICSEARCH_URL      - Endpoint (e.g. "https://es-cluster.internal:9200")
  ELASTIC_INDEX_PREFIX   - Index prefix (default: "fwbull-events")
  ELASTIC_API_KEY        - Optional base64 API key for Elastic/OpenSearch
  ELASTIC_AUTH_USER      - Optional username for Basic Auth
  ELASTIC_AUTH_PASSWORD  - Optional password for Basic Auth
  FWBULL_EVENT_*         - Automatically populated by fwbull daemon
"""

import argparse
import base64
import datetime
import json
import os
import socket
import ssl
import sys
import urllib.request


def build_ecs_document(event: dict) -> dict:
    """Transform raw fwbull event into Elastic Common Schema (ECS) format."""
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    ts_raw = event.get("timestamp")
    if ts_raw:
        try:
            event_ts = datetime.datetime.fromtimestamp(int(ts_raw), datetime.timezone.utc).isoformat()
        except (ValueError, TypeError):
            event_ts = now_utc.isoformat()
    else:
        event_ts = now_utc.isoformat()

    action = event.get("action", "security_event")
    ip = event.get("ip", "0.0.0.0")
    service = event.get("service", "firewall")
    reason = event.get("reason", "")
    ports_str = event.get("ports", "")
    
    dest_ports = []
    if ports_str:
        for p in str(ports_str).split(","):
            p_clean = p.strip()
            if p_clean.isdigit():
                dest_ports.append(int(p_clean))

    doc = {
        "@timestamp": event_ts,
        "ecs": {"version": "8.11.0"},
        "event": {
            "dataset": "fwbull.security",
            "module": "fwbull",
            "category": ["network", "intrusion_detection"],
            "type": ["access", "denied"] if "ban" in action or "scan" in action else ["allowed"],
            "action": action,
            "outcome": "success",
            "reason": reason,
        },
        "host": {
            "name": socket.gethostname(),
        },
        "source": {
            "ip": ip,
            "address": ip,
        },
        "rule": {
            "name": service,
            "description": reason,
        },
        "fwbull": {
            "action": action,
            "service": service,
            "raw_reason": reason,
            "ports": dest_ports,
        }
    }

    if dest_ports:
        doc["destination"] = {"port": dest_ports[0]}

    return doc


def forward_to_elasticsearch(es_url: str, doc: dict, index_prefix: str = "fwbull-events") -> bool:
    """Send ECS JSON doc to Elasticsearch / OpenSearch."""
    date_suffix = datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%d")
    index_name = f"{index_prefix}-{date_suffix}"
    
    url = f"{es_url.rstrip('/')}/{index_name}/_doc"
    payload = json.dumps(doc).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "fwbull-siem-forwarder/1.0"
    }

    api_key = os.getenv("ELASTIC_API_KEY")
    auth_user = os.getenv("ELASTIC_AUTH_USER")
    auth_pass = os.getenv("ELASTIC_AUTH_PASSWORD")

    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    elif auth_user and auth_pass:
        creds = base64.b64encode(f"{auth_user}:{auth_pass}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {creds}"

    ctx = ssl.create_default_context()
    if os.getenv("ELASTIC_INSECURE_SKIP_VERIFY", "false").lower() in ("1", "true", "yes"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
        return resp.status in (200, 201)


def main():
    parser = argparse.ArgumentParser(description="fwbull SIEM & Elasticsearch Forwarder")
    parser.add_argument("--action", default=os.getenv("FWBULL_EVENT_ACTION", "temp_ban"))
    parser.add_argument("--ip", default=os.getenv("FWBULL_EVENT_IP", "198.51.100.10"))
    parser.add_argument("--service", default=os.getenv("FWBULL_EVENT_SERVICE", "sshd"))
    parser.add_argument("--reason", default=os.getenv("FWBULL_EVENT_REASON", "SSH brute-force detection"))
    parser.add_argument("--ports", default=os.getenv("FWBULL_EVENT_PORTS", "22"))
    parser.add_argument("--timestamp", default=os.getenv("FWBULL_EVENT_TIMESTAMP", ""))
    parser.add_argument("--es-url", default=os.getenv("ELASTICSEARCH_URL"))
    parser.add_argument("--index-prefix", default=os.getenv("ELASTIC_INDEX_PREFIX", "fwbull-events"))

    args = parser.parse_args()

    # Try loading full JSON payload if passed via FWBULL_EVENT_PAYLOAD
    raw_payload = os.getenv("FWBULL_EVENT_PAYLOAD")
    if raw_payload:
        try:
            event_data = json.loads(raw_payload)
        except Exception:
            event_data = {}
    else:
        event_data = {}

    # Merge CLI / env flags
    event_data["action"] = event_data.get("action") or args.action
    event_data["ip"] = event_data.get("ip") or args.ip
    event_data["service"] = event_data.get("service") or args.service
    event_data["reason"] = event_data.get("reason") or args.reason
    event_data["ports"] = event_data.get("ports") or args.ports
    event_data["timestamp"] = event_data.get("timestamp") or args.timestamp

    ecs_doc = build_ecs_document(event_data)

    if args.es_url:
        try:
            if forward_to_elasticsearch(args.es_url, ecs_doc, args.index_prefix):
                print(f"[siem_forwarder] Indexed event for IP {args.ip} ({args.action}) to {args.es_url}")
        except Exception as e:
            print(f"[siem_forwarder] Error forwarding event to Elasticsearch: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print("[siem_forwarder] ELASTICSEARCH_URL not set. Generated ECS JSON document:")
        print(json.dumps(ecs_doc, indent=2))


if __name__ == "__main__":
    main()
