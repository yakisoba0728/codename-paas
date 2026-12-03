"""Check the QR-11 schedule independently of the fixture's timers."""

from datetime import datetime
import json
import re


DELAYS = {"A": 2, "B": 10, "C": 200}
SAMPLES, INTERVAL = 5, 0.3


def fields(lines, name):
    return [dict(re.findall(r"(\w+)=([^\s]+)", line)) for line in lines if line.startswith(name + " ")]


def audit_samples(lines, complete):
    samples = fields(lines, "PERF_CP_SAMPLE")
    anchors = {name: fields(lines, label) for name, label in (
        ("ready_at", "PERF_CP_READY"), ("received_at", "PERF_CP_LAST_RESPONSE"),
    )}
    counts = dict.fromkeys(DELAYS, 0)
    invalid = []
    for item in samples:
        window = item["window"]
        if window not in DELAYS:
            invalid.append({"activity": "sample_schedule", "sample": item})
            continue
        name = "ready_at" if window == "A" else "received_at"
        counts[window] += 1
        due = DELAYS[window] + (counts[window] - 1) * INTERVAL
        anchor = anchors[name]
        elapsed = ((datetime.fromisoformat(item["sampled_at"]) - datetime.fromisoformat(anchor[0][name])).total_seconds()
                   if len(anchor) == 1 and "sampled_at" in item else -1)
        if (item.get("slot_ok") == "false" or int(item["sample"]) != counts[window] or counts[window] > SAMPLES
                or not -0.001 <= elapsed - due < INTERVAL
                or abs(float(item["idle_s"]) - elapsed) > 0.002):
            invalid.append({"activity": "sample_schedule", "window": window, "sample": item["sample"], "elapsed_s": elapsed})
    if complete and any(count != SAMPLES for count in counts.values()):
        invalid.append({"activity": "sample_count", "counts": counts})
    response = anchors["received_at"]
    gc = fields(lines, "PERF_CP_GC")
    if ((complete and not gc) or
            any(len(response) != 1 or item.get("anchor") != response[0]["received_at"] for item in gc)):
        invalid.append({"activity": "gc_anchor"})
    return invalid


def exceeded_sample(lines):
    """Retain a completed sample's failure even when Go cannot finish the run."""
    samples = [item for item in fields(lines, "PERF_CP_SAMPLE") if item.get("slot_ok") == "true"]
    operational = any(item.get("operational") == "true" for item in fields(lines, "PERF_CP_ROLES"))
    if any(int(item["rss_kib"]) > 200 * 1024 for item in samples):
        return "rss_budget_exceeded" if operational else "rss_lower_bound_exceeded"
    if any(int(item["postgres_rss_kib"]) > 256 * 1024 for item in samples):
        return "postgres_rss_budget_exceeded"
    api = {window: [int(json.loads(item["roles"])["api"]["rss_kib"]) for item in samples if item["window"] == window]
           for window in ("A", "B")}
    if len(api["A"]) == SAMPLES and api["B"] and max(api["B"]) - max(api["A"]) > 16 * 1024:
        return "api_rss_regression"
    return None


def audit_harness_runtime(events, lines):
    """The Go test process reports explicit runtime.GC and debug.FreeOSMemory calls."""
    windows = [(fields(lines, name), field, fields(lines, end)) for name, field, end in (
        ("PERF_CP_READY", "ready_at", "PERF_CP_COLD_END"),
        ("PERF_CP_LAST_RESPONSE", "received_at", "PERF_CP_USED_END"),
    )]
    intervals = [
        (datetime.fromisoformat(start[0][field]), datetime.fromisoformat(end[0]["ended_at"]) if end else None)
        for start, field, end in windows if start
    ]
    invalid = []
    for event in events:
        if event.get("Test") != "TestPerformanceOnboarding":
            continue
        raw = event.get("Output", "").rstrip()
        if not raw.endswith(" (forced)") or not raw.startswith(("gc ", "scav ")):
            continue
        at = datetime.fromisoformat(event["Time"])
        if any(at >= begin and (end is None or at <= end) for begin, end in intervals):
            kind = "harness_forced_gc" if raw.startswith("gc ") else "harness_os_memory_return"
            invalid.append({"activity": kind, "at": event["Time"]})
    return invalid
