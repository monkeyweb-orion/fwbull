#!/usr/bin/env python3
"""
Example External Threat Detector & IPC Extension in Python for fwbull.

This script demonstrates:
1. Streaming real-time NDJSON security events from /run/fwbull/events.sock
2. Sending dynamic temp-ban / unban commands via /run/fwbull/control.sock

Prerequisites in fwbull.toml:
  [plugins]
  enabled = true
  events_socket = "/run/fwbull/events.sock"
  control_socket = "/run/fwbull/control.sock"
"""

import socket
import json
import sys
import os
import time

EVENTS_SOCK = os.getenv("FWBULL_EVENTS_SOCK", "/run/fwbull/events.sock")
CONTROL_SOCK = os.getenv("FWBULL_CONTROL_SOCK", "/run/fwbull/control.sock")

def send_control_command(command: dict, socket_path: str = CONTROL_SOCK) -> dict:
    """Send a command to fwbull control socket and receive response."""
    if not os.path.exists(socket_path):
        raise FileNotFoundError(f"Control socket not found at {socket_path}")

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.connect(socket_path)
        payload = json.dumps(command) + "\n"
        client.sendall(payload.encode("utf-8"))
        
        response_data = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response_data += chunk
            if b"\n" in chunk:
                break
        
        return json.loads(response_data.decode("utf-8").strip())
    finally:
        client.close()

def ban_ip(ip: str, seconds: int = 3600, comment: str = "Python external detector threat"):
    """Submit a temporary ban request to fwbull."""
    cmd = {
        "action": "temp_ban",
        "ip": ip,
        "seconds": seconds,
        "comment": comment
    }
    return send_control_command(cmd)

def listen_event_stream(socket_path: str = EVENTS_SOCK):
    """Stream live events from fwbull events socket."""
    if not os.path.exists(socket_path):
        print(f"Events socket not found at {socket_path}. Is fwbull daemon running with [plugins] enabled?")
        return

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(socket_path)
    print(f"Connected to fwbull event stream at {socket_path}. Listening for events...")

    buffer = ""
    try:
        while True:
            data = client.recv(4096).decode("utf-8")
            if not data:
                break
            buffer += data
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if line.strip():
                    event = json.loads(line)
                    print(f"📡 Received Event: action={event.get('action')}, IP={event.get('ip')}, reason={event.get('reason')}")
    except KeyboardInterrupt:
        print("\nExiting event stream listener.")
    finally:
        client.close()

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--ban":
        if len(sys.argv) < 3:
            print("Usage: python3 threat_detector.py --ban <IP> [seconds]")
            sys.exit(1)
        target_ip = sys.argv[2]
        ban_time = int(sys.argv[3]) if len(sys.argv) > 3 else 3600
        resp = ban_ip(target_ip, ban_time)
        print("Response from fwbull:", resp)
    else:
        listen_event_stream()
