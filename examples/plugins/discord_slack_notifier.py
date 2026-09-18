#!/usr/bin/env python3
"""
Discord & Slack Rich Security Notifier Plugin for fwbull.

This script formats fwbull security events (bans, port scans, unbans, alerts)
into rich embeds / visual blocks and dispatches them via Webhooks to Discord
and/or Slack.

Zero external dependencies: Uses only the Python standard library.

Usage in fwbull.toml:
  [notifications]
  enabled = true
  on_ban = "python3 /etc/fwbull/plugins/discord_slack_notifier.py --action {action} --ip {ip} --service {service} --reason '{reason}' --ports '{ports}' --timestamp {timestamp}"
  on_unban = "python3 /etc/fwbull/plugins/discord_slack_notifier.py --action unban --ip {ip} --reason '{reason}'"
  on_portscan = "python3 /etc/fwbull/plugins/discord_slack_notifier.py --action portscan --ip {ip} --ports '{ports}' --reason '{reason}'"

Environment Variables:
  DISCORD_WEBHOOK_URL  - Discord webhook endpoint URL
  SLACK_WEBHOOK_URL    - Slack incoming webhook URL
  FWBULL_EVENT_*       - Injected automatically by fwbull daemon
"""

import argparse
import datetime
import json
import os
import socket
import sys
import urllib.parse
import urllib.request


def get_severity_color(action: str) -> tuple[int, str]:
    """Returns (Discord Hex Int, Slack Hex String)."""
    action_lower = action.lower()
    if "permanent" in action_lower or "exploit" in action_lower:
        return 0xD32F2F, "#D32F2F"  # Dark Red
    elif "temp" in action_lower or "ban" in action_lower or "scan" in action_lower:
        return 0xF57C00, "#F57C00"  # Orange / Amber
    elif "unban" in action_lower or "dyndns" in action_lower:
        return 0x388E3C, "#388E3C"  # Green
    return 0x1976D2, "#1976D2"      # Blue / Info


def format_timestamp(ts_raw: str | int) -> str:
    try:
        ts_int = int(ts_raw)
        return datetime.datetime.fromtimestamp(ts_int, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError):
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def send_discord_webhook(webhook_url: str, event_data: dict) -> bool:
    color_int, _ = get_severity_color(event_data["action"])
    hostname = socket.gethostname()

    fields = [
        {"name": "Action", "value": f"`{event_data['action']}`", "inline": True},
        {"name": "Target IP", "value": f"`{event_data['ip']}`", "inline": True},
        {"name": "Service / Module", "value": f"`{event_data['service']}`", "inline": True},
    ]

    if event_data.get("ports"):
        fields.append({"name": "Target Ports", "value": f"`{event_data['ports']}`", "inline": True})

    fields.append({"name": "Reason", "value": event_data["reason"], "inline": False})

    embed = {
        "title": f"🛡️ fwbull Security Alert — {event_data['action'].upper()}",
        "description": f"Security action triggered on node **{hostname}**.",
        "color": color_int,
        "fields": fields,
        "footer": {
            "text": f"fwbull Firewall • {format_timestamp(event_data['timestamp'])}"
        }
    }

    payload = {
        "username": "fwbull-defense",
        "avatar_url": "https://raw.githubusercontent.com/fernando/fwbull/main/docs/assets/shield-icon.png",
        "embeds": [embed]
    }

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "fwbull-plugin-notifier/1.0"
        }
    )

    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status in (200, 204)


def send_slack_webhook(webhook_url: str, event_data: dict) -> bool:
    _, color_hex = get_severity_color(event_data["action"])
    hostname = socket.gethostname()

    fields = [
        f"*Action:*\n`{event_data['action']}`",
        f"*Target IP:*\n`{event_data['ip']}`",
        f"*Service:*\n`{event_data['service']}`",
        f"*Node:*\n`{hostname}`",
    ]
    if event_data.get("ports"):
        fields.append(f"*Ports:*\n`{event_data['ports']}`")

    attachment = {
        "color": color_hex,
        "title": f"🛡️ fwbull Alert: {event_data['action']} ({event_data['ip']})",
        "text": f"*Reason:* {event_data['reason']}\n*Time:* {format_timestamp(event_data['timestamp'])}",
        "fields": [{"title": "", "value": f, "short": True} for f in fields],
        "footer": "fwbull Firewall Automation",
    }

    payload = {
        "text": f"🚨 *fwbull Security Event Detected:* `{event_data['action']}` on `{event_data['ip']}`",
        "attachments": [attachment]
    }

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "fwbull-plugin-notifier/1.0"
        }
    )

    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status == 200


def main():
    parser = argparse.ArgumentParser(description="fwbull Discord & Slack Notifier Plugin")
    parser.add_argument("--action", default=os.getenv("FWBULL_EVENT_ACTION", "temp_ban"))
    parser.add_argument("--ip", default=os.getenv("FWBULL_EVENT_IP", "127.0.0.1"))
    parser.add_argument("--service", default=os.getenv("FWBULL_EVENT_SERVICE", "general"))
    parser.add_argument("--reason", default=os.getenv("FWBULL_EVENT_REASON", "Security rule violation"))
    parser.add_argument("--ports", default=os.getenv("FWBULL_EVENT_PORTS", ""))
    parser.add_argument("--timestamp", default=os.getenv("FWBULL_EVENT_TIMESTAMP", ""))
    parser.add_argument("--discord-url", default=os.getenv("DISCORD_WEBHOOK_URL"))
    parser.add_argument("--slack-url", default=os.getenv("SLACK_WEBHOOK_URL"))

    args = parser.parse_args()

    event_data = {
        "action": args.action,
        "ip": args.ip,
        "service": args.service,
        "reason": args.reason,
        "ports": args.ports,
        "timestamp": args.timestamp,
    }

    sent = False

    if args.discord_url:
        try:
            if send_discord_webhook(args.discord_url, event_data):
                print(f"[discord_notifier] Successfully sent Discord webhook for {args.ip} ({args.action})")
                sent = True
        except Exception as e:
            print(f"[discord_notifier] Failed to dispatch Discord alert: {e}", file=sys.stderr)

    if args.slack_url:
        try:
            if send_slack_webhook(args.slack_url, event_data):
                print(f"[slack_notifier] Successfully sent Slack webhook for {args.ip} ({args.action})")
                sent = True
        except Exception as e:
            print(f"[slack_notifier] Failed to dispatch Slack alert: {e}", file=sys.stderr)

    if not args.discord_url and not args.slack_url:
        print("[notifier] No webhook URLs set (DISCORD_WEBHOOK_URL / SLACK_WEBHOOK_URL). Dry-run output:")
        print(json.dumps(event_data, indent=2))


if __name__ == "__main__":
    main()
