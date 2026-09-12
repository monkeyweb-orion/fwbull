#!/usr/bin/env python3
"""
Example Python notification plugin for fwbull.
Sends instant security event alerts to Telegram or Webhooks.

Usage via fwbull.toml:
  [notifications]
  enabled = true
  on_ban = "python3 /etc/fwbull/plugins/notify_telegram.py --ip {ip} --service {service} --reason '{reason}'"
"""

import os
import sys
import argparse
import json
import urllib.request
import urllib.parse

def send_telegram(bot_token: str, chat_id: str, message: str):
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = json.dumps({
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML"
    }).encode("utf-8")
    
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "fwbull-notify/1.0"}
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status == 200

def main():
    parser = argparse.ArgumentParser(description="fwbull Telegram Alert Plugin")
    parser.add_argument("--ip", default=os.getenv("FWBULL_EVENT_IP", "Unknown IP"))
    parser.add_argument("--service", default=os.getenv("FWBULL_EVENT_SERVICE", "general"))
    parser.add_argument("--action", default=os.getenv("FWBULL_EVENT_ACTION", "ban"))
    parser.add_argument("--reason", default=os.getenv("FWBULL_EVENT_REASON", "Security policy violation"))
    args = parser.parse_args()

    bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")

    message = (
        f"🚨 <b>[fwbull Security Alert]</b>\n"
        f"• <b>Action:</b> {args.action}\n"
        f"• <b>IP:</b> <code>{args.ip}</code>\n"
        f"• <b>Service:</b> {args.service}\n"
        f"• <b>Reason:</b> {args.reason}\n"
    )

    print(f"[notify_telegram] Processing alert for IP {args.ip} ({args.action})")

    if bot_token and chat_id:
        try:
            send_telegram(bot_token, chat_id, message)
            print("[notify_telegram] Telegram message delivered successfully")
        except Exception as e:
            print(f"[notify_telegram] Failed to send Telegram alert: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print("[notify_telegram] TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not set. Alert printed to stdout.")

if __name__ == "__main__":
    main()
