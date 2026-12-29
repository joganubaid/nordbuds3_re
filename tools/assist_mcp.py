#!/usr/bin/env python3
"""Minimal stdio MCP client for a local IDA Assist bridge.

The bridge binary is resolved from (in order):
  1. the IDA_ASSIST_BRIDGE environment variable,
  2. ``ida-assist`` on PATH,
  3. ``~/.local/bin/ida-assist``.

Usage:
  python3 tools/assist_mcp.py list
  python3 tools/assist_mcp.py call <tool_name> '<json arguments>'
"""

from __future__ import annotations

import json
import os
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path


def find_bridge() -> str:
    env = os.environ.get("IDA_ASSIST_BRIDGE")
    if env:
        return env
    found = shutil.which("ida-assist")
    if found:
        return found
    return str(Path.home() / ".local" / "bin" / "ida-assist")


class Bridge:
    def __init__(self):
        bridge = find_bridge()
        if not (os.path.isfile(bridge) and os.access(bridge, os.X_OK)):
            raise SystemExit(
                "Error: ida-assist bridge not found at %r. "
                "Set IDA_ASSIST_BRIDGE to its path." % bridge
            )
        self.p = subprocess.Popen(
            [bridge, "--mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.id = 0
        self._send({
            "jsonrpc": "2.0", "id": self._next(), "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "nordbuds3_re", "version": "1"},
            },
        })
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _next(self):
        self.id += 1
        return self.id

    def _send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def _read(self, want_id=None, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([self.p.stdout], [], [], 0.5)
            if not r:
                continue
            line = self.p.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if want_id is None or msg.get("id") == want_id:
                return msg
        return None

    def request(self, method, params):
        i = self._next()
        self._send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
        return self._read(i)

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        self.p.terminate()


def main():
    b = Bridge()
    try:
        if len(sys.argv) < 2 or sys.argv[1] == "list":
            r = b.request("tools/list", {})
            tools = (r or {}).get("result", {}).get("tools", [])
            print(f"{len(tools)} tools:")
            for t in tools:
                print("  -", t["name"], "::", (t.get("description") or "")[:120])
        elif sys.argv[1] == "call":
            name = sys.argv[2]
            args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
            r = b.request("tools/call", {"name": name, "arguments": args})
            print(json.dumps(r, indent=2, ensure_ascii=False))
        else:
            print(__doc__)
            return 1
    finally:
        b.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
