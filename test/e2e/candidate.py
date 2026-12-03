"""Collect the candidate identity and the host's measurement conditions."""

from datetime import datetime, timezone
from pathlib import Path

from process import output


def checkout():
    head = output(["git", "rev-parse", "HEAD"]).stdout.decode().strip()
    dirty = bool(output(["git", "status", "--porcelain"]).stdout)
    flags = output(["git", "ls-files", "-v", "-z"]).stdout.split(b"\0")
    hidden = any(line.startswith(b"S ") or line[:1].islower() for line in flags)
    return head, dirty or hidden


def load_sample():
    return {"utc": datetime.now(timezone.utc).isoformat(),
            "uptime_s": float(Path("/proc/uptime").read_text().split()[0]),
            "load": [float(value) for value in Path("/proc/loadavg").read_text().split()[:3]]}
