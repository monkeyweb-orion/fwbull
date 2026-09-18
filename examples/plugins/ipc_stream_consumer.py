#!/usr/bin/env python3
"""
Real-time Asynchronous IPC Stream Consumer & Daemon for fwbull.

Connects to the fwbull Unix Domain Socket (/run/fwbull/events.sock) and
streams NDJSON security events asynchronously with automatic reconnection,
exponential backoff, and extensible event handler dispatching.

Zero external dependencies: Uses Python's built-in asyncio standard library.

Prerequisites in fwbull.toml:
  [plugins]
  enabled = true
  events_socket = "/run/fwbull/events.sock"
  control_socket = "/run/fwbull/control.sock"

Usage:
  python3 examples/plugins/ipc_stream_consumer.py --socket /run/fwbull/events.sock
"""

import argparse
import asyncio
import datetime
import json
import logging
import os
import signal
import sys
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("fwbull.ipc_consumer")


class FwbullEventConsumer:
    def __init__(self, events_socket: str, control_socket: str | None = None, auto_reconnect: bool = True):
        self.events_socket = events_socket
        self.control_socket = control_socket
        self.auto_reconnect = auto_reconnect
        self.running = True
        self.stats = {
            "total_events": 0,
            "temp_bans": 0,
            "perm_bans": 0,
            "unbans": 0,
            "portscans": 0,
            "start_time": time.time(),
        }

    async def handle_event(self, event: dict):
        """Dispatches event to domain-specific business logic."""
        action = event.get("action", "unknown")
        ip = event.get("ip", "N/A")
        reason = event.get("reason", "N/A")
        service = event.get("service", "N/A")
        
        self.stats["total_events"] += 1

        if action == "temp_ban":
            self.stats["temp_bans"] += 1
            duration = event.get("duration_secs", 0)
            logger.info(f"🚫 [TEMP_BAN] IP={ip} Service={service} Duration={duration}s Reason='{reason}'")
            # Example: Trigger custom mitigation, rate limit upstream, or sync to edge router

        elif action == "permanent_ban":
            self.stats["perm_bans"] += 1
            ban_count = event.get("ban_count", 1)
            logger.warning(f"⛔ [PERM_BAN] IP={ip} Service={service} Strike={ban_count} Reason='{reason}'")
            # Example: Send emergency ticket to SOC team

        elif action == "unban":
            self.stats["unbans"] += 1
            logger.info(f"✅ [UNBAN] IP={ip} Reason='{reason}'")

        elif action == "portscan":
            self.stats["portscans"] += 1
            ports = event.get("ports", [])
            logger.warning(f"🔍 [PORTSCAN] IP={ip} Scanned Ports={ports} Reason='{reason}'")

        elif action == "exploit_detected":
            logger.critical(f"🚨 [EXPLOIT] Path={event.get('path')} Quarantined={event.get('quarantined')} Reason='{reason}'")

        elif action == "process_alert":
            logger.warning(f"⚠️ [PROCESS_ALERT] PID={event.get('pid')} Exe={event.get('exe_path')} Killed={event.get('killed')}")

        elif action == "cluster_sync":
            logger.info(f"🌐 [CLUSTER_SYNC] Node={event.get('node_id')} TargetIP={ip} Action={event.get('sync_action')}")

        else:
            logger.info(f"📡 [EVENT] action={action} data={event}")

    async def run(self):
        """Main consumer loop with exponential backoff reconnect."""
        backoff = 1.0
        max_backoff = 30.0

        logger.info(f"Starting fwbull IPC Stream Consumer on {self.events_socket}")

        while self.running:
            if not os.path.exists(self.events_socket):
                logger.debug(f"Socket {self.events_socket} not found. Waiting {backoff:.1f}s...")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 1.5, max_backoff)
                continue

            try:
                logger.info(f"Connecting to Unix socket {self.events_socket}...")
                reader, writer = await asyncio.open_unix_connection(self.events_socket)
                logger.info("Successfully connected to fwbull real-time event stream!")
                backoff = 1.0  # Reset backoff upon successful connection

                while self.running:
                    line = await reader.readline()
                    if not line:
                        logger.warning("Event stream disconnected by server.")
                        break

                    line_str = line.decode("utf-8").strip()
                    if not line_str:
                        continue

                    try:
                        event = json.loads(line_str)
                        await self.handle_event(event)
                    except json.JSONDecodeError as e:
                        logger.error(f"Failed to parse JSON event: {e} | Raw: {line_str}")

                writer.close()
                await writer.wait_closed()

            except (ConnectionRefusedError, FileNotFoundError, OSError) as e:
                logger.warning(f"Connection error on {self.events_socket}: {e}. Retrying in {backoff:.1f}s...")
            except Exception as e:
                logger.error(f"Unexpected error in event loop: {e}", exc_info=True)

            if not self.auto_reconnect:
                break

            await asyncio.sleep(backoff)
            backoff = min(backoff * 1.5, max_backoff)

    def print_summary(self):
        uptime = time.time() - self.stats["start_time"]
        logger.info("=== Event Stream Summary ===")
        logger.info(f"Uptime: {uptime:.1f}s | Total Events: {self.stats['total_events']}")
        logger.info(f"Temp Bans: {self.stats['temp_bans']} | Perm Bans: {self.stats['perm_bans']}")
        logger.info(f"Unbans: {self.stats['unbans']} | Portscans: {self.stats['portscans']}")


def main():
    parser = argparse.ArgumentParser(description="fwbull Real-time IPC Stream Consumer")
    parser.add_argument(
        "--socket",
        default=os.getenv("FWBULL_EVENTS_SOCK", "/run/fwbull/events.sock"),
        help="Path to fwbull events Unix socket"
    )
    parser.add_argument(
        "--control-socket",
        default=os.getenv("FWBULL_CONTROL_SOCK", "/run/fwbull/control.sock"),
        help="Path to fwbull control Unix socket"
    )
    parser.add_argument(
        "--no-reconnect",
        action="store_true",
        help="Disable automatic reconnection on socket close"
    )
    args = parser.parse_args()

    consumer = FwbullEventConsumer(
        events_socket=args.socket,
        control_socket=args.control_socket,
        auto_reconnect=not args.no_reconnect
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def handle_sigint():
        logger.info("Signal received, shutting down IPC consumer...")
        consumer.running = False
        consumer.print_summary()
        loop.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, handle_sigint)
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(consumer.run())
    except KeyboardInterrupt:
        pass
    finally:
        consumer.print_summary()


if __name__ == "__main__":
    main()
