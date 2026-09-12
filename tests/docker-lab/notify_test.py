#!/usr/bin/env python3
import sys
import os
import json
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("--ip", default=os.getenv("FWBULL_EVENT_IP", "unknown"))
parser.add_argument("--service", default=os.getenv("FWBULL_EVENT_SERVICE", "general"))
parser.add_argument("--reason", default=os.getenv("FWBULL_EVENT_REASON", "none"))
args = parser.parse_args()

log_entry = {
    "action": os.getenv("FWBULL_EVENT_ACTION", "ban"),
    "ip": args.ip,
    "service": args.service,
    "reason": args.reason,
    "payload": os.getenv("FWBULL_EVENT_PAYLOAD", "{}")
}

with open("/tmp/fwbull_events.log", "a") as f:
    f.write(json.dumps(log_entry) + "\n")

print(f"[notify_test] Recorded event for IP {args.ip} to /tmp/fwbull_events.log")
