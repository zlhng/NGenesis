"""Replay recorded serial frames or TCP payloads with original timing and compare replies."""
from __future__ import annotations

import socket
import time
from typing import Callable, List, Optional, Tuple

from .netparse import conversation
from .pcapng import DIR_INBOUND, DIR_OUTBOUND, LINKTYPE_USER0, read_packets
from .serialio import open_port

Step = Tuple[float, bytes, bytes]   # (ts, payload to send, expected reply)


def steps_from_frames(frames: List[Tuple[float, int, bytes]], send_dir: int) -> List[Step]:
    steps: List[list] = []
    for ts, d, data in sorted(frames, key=lambda x: x[0]):
        if d == send_dir:
            steps.append([ts, data, b""])
        elif steps:
            steps[-1][2] += data
    return [tuple(s) for s in steps]


def serial_frames(path: str, port_name: Optional[str] = None) -> List[Tuple[float, int, bytes]]:
    return [(p.ts, p.direction, p.data) for p in read_packets(path)
            if p.linktype == LINKTYPE_USER0 and (port_name is None or p.if_name == port_name)]


def run_steps(steps: List[Step], send: Callable[[bytes], None], recv: Callable[[float], bytes],
              speed: float = 1.0, reply_timeout: float = 1.0, log=print) -> dict:
    if not steps:
        log("nothing to replay")
        return {"steps": 0, "match": 0, "mismatch": 0, "no_reply_expected": 0}
    t0, wall0 = steps[0][0], time.time()
    stats = {"steps": len(steps), "match": 0, "mismatch": 0, "no_reply_expected": 0}
    for i, (ts, data, expected) in enumerate(steps):
        delay = (ts - t0) / speed - (time.time() - wall0)
        if delay > 0:
            time.sleep(delay)
        send(data)
        if i + 1 < len(steps):
            window = max(0.02, (steps[i + 1][0] - ts) / speed)
        else:
            window = reply_timeout
        got = b""
        deadline = time.time() + window
        while time.time() < deadline:
            chunk = recv(max(0.001, min(0.05, deadline - time.time())))
            if chunk:
                got += chunk
                if expected and len(got) >= len(expected):
                    break
        if not expected:
            stats["no_reply_expected"] += 1
            verdict = "sent"
        elif got == expected:
            stats["match"] += 1
            verdict = "OK"
        else:
            stats["mismatch"] += 1
            verdict = "DIFF"
        log(f"[{i + 1}/{len(steps)}] {verdict:4} TX {data.hex(' ')}"
            + (f"\n          got {got.hex(' ') or '(nothing)'}" if verdict == "DIFF" or not expected and got else "")
            + (f"\n          exp {expected.hex(' ')}" if verdict == "DIFF" else ""))
    log(f"done: {stats}")
    return stats


def replay_serial(path: str, port: str, baud: int, direction: str = "tx", speed: float = 1.0,
                  iface: Optional[str] = None, reply_timeout: float = 1.0, log=print) -> dict:
    send_dir = DIR_OUTBOUND if direction == "tx" else DIR_INBOUND
    steps = steps_from_frames(serial_frames(path, iface), send_dir)
    ser = open_port(port, baud, 0.01)

    def recv(timeout: float) -> bytes:
        ser.timeout = timeout
        return ser.read(ser.in_waiting or 1)

    try:
        return run_steps(steps, ser.write, recv, speed, reply_timeout, log)
    finally:
        ser.close()


def replay_tcp(path: str, server_port: int, to: str, speed: float = 1.0,
               server_ip: Optional[str] = None, reply_timeout: float = 1.0, log=print) -> dict:
    host, port = to.rsplit(":", 1)
    steps = steps_from_frames(conversation(path, server_port, server_ip), DIR_OUTBOUND)
    sock = socket.create_connection((host, int(port)), timeout=5)

    def recv(timeout: float) -> bytes:
        sock.settimeout(timeout)
        try:
            return sock.recv(65536)
        except socket.timeout:
            return b""

    try:
        return run_steps(steps, sock.sendall, recv, speed, reply_timeout, log)
    finally:
        sock.close()
