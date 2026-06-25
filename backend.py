#!/usr/bin/env python3
"""Real-time backend for the Automotive Cybersecurity Toolkit.

The default adapter streams a safe simulated CAN/UDS feed over Server-Sent
Events. The adapter boundary is intentionally small so a company pilot can
replace SimulatorCanAdapter with a python-can implementation for CANable,
SocketCAN, PCAN, Vector, Kvaser, or a vehicle bench gateway.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import queue
import random
import threading
import time
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parent
ATTACK_QUEUE: "queue.Queue[str]" = queue.Queue()


def hex_bytes(values: list[int]) -> list[str]:
    return [f"{value & 0xFF:02X}" for value in values]


class SimulatorCanAdapter:
    """Safe real-time source used for manager demos and offline development."""

    signals = [
        ("0C9", "engine", "rpm", [0x12, 0x40, 0x00, 0x00, 0x44, 0x88, 0x00, 0x10]),
        ("1A6", "brake", "wheel-speed", [0x22, 0x21, 0x20, 0x22, 0x1F, 0x00, 0x00, 0x00]),
        ("244", "body", "doors", [0x00, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00]),
        ("2F1", "gateway", "heartbeat", [0xAA, 0x55, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00]),
        ("3D0", "engine", "throttle", [0x10, 0x18, 0x20, 0x28, 0x00, 0x00, 0x00, 0x00]),
        ("430", "body", "lighting", [0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00]),
    ]

    def frames(self):
        while True:
            try:
                attack = ATTACK_QUEUE.get_nowait()
                yield from self.attack_frames(attack)
            except queue.Empty:
                pass

            can_id, source, signal, payload = random.choice(self.signals)
            data = [
                max(0, min(255, byte + random.randint(-3, 4) if index < 4 else byte))
                for index, byte in enumerate(payload)
            ]
            yield self.frame(can_id, source, signal, data)
            time.sleep(0.18)

    def frame(self, can_id: str, source: str, signal: str, data: list[int]) -> dict:
        return {
            "type": "frame",
            "frame": {
                "timestamp": time.strftime("%H:%M:%S"),
                "id": can_id,
                "source": source,
                "signal": signal,
                "dlc": len(data),
                "data": hex_bytes(data),
            },
        }

    def attack_frames(self, attack: str):
        if attack == "flood":
            for index in range(45):
                yield self.frame("000", "backend-attack", "dominant-bus-flood", [0xFF, 0xFF, index, 0, 0xAA, 0x55, 0, 0])
                time.sleep(0.015)
        elif attack == "replay":
            for _ in range(18):
                yield self.frame("1A6", "backend-replay", "replayed-wheel-speed", [0x34, 0x34, 0x34, 0x34, 0, 0, 0, 0])
                time.sleep(0.035)
        elif attack == "spoof":
            yield self.frame("0C9", "engine", "rpm", [0x12, 0x48, 0, 0, 0, 0, 0, 0])
            yield self.frame("0C9", "backend-rogue-node", "spoofed-rpm", [0x7F, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0])
        elif attack == "uds":
            uds_frames = [
                ("7E3", "tester", "security-access-seed", [0x27, 0x01, 0, 0, 0, 0, 0, 0]),
                ("7EB", "gateway", "security-access-response", [0x67, 0x01, 0xAA, 0x10, 0x4C, 0x39, 0, 0]),
                ("7E3", "tester", "extended-session", [0x10, 0x03, 0, 0, 0, 0, 0, 0]),
                ("7E3", "tester", "write-did", [0x2E, 0xF1, 0x80, 0x99, 0x99, 0, 0, 0]),
                ("7E3", "tester", "routine-control", [0x31, 0x01, 0xFF, 0x00, 0, 0, 0, 0]),
                ("7E3", "tester", "request-download", [0x34, 0x00, 0x44, 0x00, 0x10, 0, 0, 0]),
                ("7E3", "tester", "clear-dtc", [0x14, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]),
            ]
            for item in uds_frames:
                yield self.frame(*item)
                time.sleep(0.08)


class ToolkitHandler(SimpleHTTPRequestHandler):
    server_version = "AutoSecToolkit/1.0"

    def translate_path(self, path: str) -> str:
        parsed = urlparse(path).path
        if parsed == "/":
            parsed = "/index.html"
        return str((ROOT / parsed.lstrip("/")).resolve())

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/events":
            self.stream_events()
            return
        if parsed.path == "/health":
            self.write_json({"status": "ok", "adapter": "simulator"})
            return
        super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/attack":
            attack = parse_qs(parsed.query).get("type", ["uds"])[0]
            ATTACK_QUEUE.put(attack)
            self.write_json({"queued": attack})
            return
        self.send_error(HTTPStatus.NOT_FOUND, "Unknown endpoint")

    def stream_events(self):
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        adapter = SimulatorCanAdapter()
        self.write_event({"type": "status", "message": "Python real-time stream active"})
        for message in adapter.frames():
            try:
                self.write_event(message)
            except (BrokenPipeError, ConnectionResetError):
                break

    def write_event(self, payload: dict):
        encoded = f"data: {json.dumps(payload)}\n\n".encode("utf-8")
        self.wfile.write(encoded)
        self.wfile.flush()

    def write_json(self, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def guess_type(self, path):
        return mimetypes.guess_type(path)[0] or "application/octet-stream"


def main():
    parser = argparse.ArgumentParser(description="Run the Automotive Cybersecurity Toolkit backend.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8000, type=int)
    args = parser.parse_args()

    os.chdir(ROOT)
    server = ThreadingHTTPServer((args.host, args.port), ToolkitHandler)
    print(f"Automotive Cybersecurity Toolkit backend running at http://{args.host}:{args.port}")
    print("Open the URL above, then click 'Connect Live Backend'. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping backend.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
