#!/usr/bin/env python3
"""Send syslog messages over UDP and TCP (RFC 3164 style)."""
import socket
import argparse
from datetime import datetime

FACILITY = 16  # local0
SEVERITY = 6   # informational

def make_message(tag: str, content: str, hostname: str) -> str:
    pri = FACILITY * 8 + SEVERITY
    timestamp = datetime.now().strftime("%b %d %H:%M:%S")
    return f"<{pri}>{timestamp} {hostname} {tag}: {content}"

def send_udp(host: str, port: int, message: str):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(message.encode(), (host, port))

def send_tcp(host: str, port: int, message: str):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((host, port))
        # Octet counting (RFC 6587), widely supported
        s.sendall(f"{len(message)} {message}".encode())

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Syslog test sender")
    p.add_argument("host")
    p.add_argument("--port", type=int, default=514)
    p.add_argument("-n", type=int, default=1, help="number of messages")
    p.add_argument("--tag", default="testapp")
    args = p.parse_args()

    hostname = socket.gethostname()
    for i in range(1, args.n + 1):
        msg = make_message(args.tag, f"test message {i} of {args.n}", hostname)
        send_udp(args.host, args.port, msg)
        send_tcp(args.host, args.port, msg)
        print(f"Sent: {msg}")
