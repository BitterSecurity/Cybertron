#!/usr/bin/env python3
"""Measure a small synthetic reproducibility comparison; no performance claims implied."""

import argparse
import datetime
import json
import math
import os
import platform
import re
import stat
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from reproducibility import InvalidInput, compare_directories

SCHEMA_VERSION = 1
BENCHMARK = "reproducibility-directories-v1"
FILES = 32
FILE_BYTES = 16384
RUNS = 5
METRICS = ("median_wall_seconds", "max_traced_peak_bytes")
HISTORY_LIMIT = 100
HISTORY_BYTES = 1048576
RELEASE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")


def identity():
    """Identify the workload and runtime needed for meaningful comparisons."""
    return {
        "benchmark": BENCHMARK,
        "workload": {"files_per_directory": FILES, "bytes_per_file": FILE_BYTES,
                     "directories": 2, "runs": RUNS},
        "runtime": {"python_implementation": platform.python_implementation(),
                    "python_version": "%d.%d" % sys.version_info[:2],
                    "system": platform.system(), "machine": platform.machine()},
    }


def measure():
    """Measure comparison only: setup and teardown are outside both measurements.

    Wall time is the median of RUNS comparisons. The memory metric is the
    maximum per-run tracemalloc peak, including the returned comparison report;
    it is Python-traced allocation, not RSS or total process memory.
    """
    durations, peaks = [], []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        first, second = root / "a", root / "b"
        first.mkdir()
        second.mkdir()
        for index in range(FILES):
            content = bytes([index % 256]) * FILE_BYTES
            name = "file-%03d" % index
            (first / name).write_bytes(content)
            (second / name).write_bytes(content)
        for _ in range(RUNS):
            tracemalloc.start()
            try:
                start = time.perf_counter()
                result = compare_directories(first, second)
                durations.append(time.perf_counter() - start)
                peaks.append(tracemalloc.get_traced_memory()[1])
            finally:
                tracemalloc.stop()
            if result["status"] != "same" or result["counts"]["same"] != FILES:
                raise RuntimeError("synthetic comparison failed")
    return {"median_wall_seconds": statistics.median(durations),
            "max_traced_peak_bytes": max(peaks)}


def validate_baseline(baseline, expected_identity):
    """Reject malformed or differently configured measurements."""
    if not isinstance(baseline, dict):
        raise ValueError("incompatible baseline")
    if type(baseline.get("schema_version")) is not int or baseline["schema_version"] != SCHEMA_VERSION:
        raise ValueError("incompatible baseline")
    if baseline.get("status") not in ("measured", "pass", "fail"):
        raise ValueError("incompatible baseline")
    if any(baseline.get(key) != value for key, value in expected_identity.items()):
        raise ValueError("incompatible baseline")
    metrics = baseline.get("metrics")
    if not isinstance(metrics, dict) or set(metrics) != set(METRICS):
        raise ValueError("incompatible baseline")
    for value in metrics.values():
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError("incompatible baseline")
    return metrics


def compare_metrics(metrics, baseline, tolerance):
    """Return whether every measured metric is within the relative tolerance."""
    return all(metrics[name] <= baseline[name] * (1 + tolerance) for name in METRICS)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate history key")
        result[key] = value
    return result


def update_history(path, current_identity, metrics, baseline_path=None, release=None):
    """Append to a compatible history under an exclusive local lock."""
    if baseline_path is not None:
        if path.resolve() == baseline_path.resolve():
            raise ValueError("history collides with baseline")
        if path.exists() and baseline_path.exists() and os.path.samefile(path, baseline_path):
            raise ValueError("history collides with baseline")
    lock = path.with_name(path.name + ".lock")
    lock_fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    temp_name = None
    try:
        os.close(lock_fd)
        try:
            info = path.lstat()
        except FileNotFoundError:
            info = None
        if info is None:
            entries = []
        else:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("invalid history file")
            with path.open("rb") as stream:
                data = stream.read(HISTORY_BYTES + 1)
            if len(data) > HISTORY_BYTES:
                raise ValueError("history too large")
            history = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
            if (not isinstance(history, dict)
                    or set(history) != {"schema_version", "identity", "entries"}
                    or type(history["schema_version"]) is not int
                    or history["schema_version"] != 1
                    or json.dumps(history["identity"], sort_keys=True, allow_nan=False)
                    != json.dumps(current_identity, sort_keys=True, allow_nan=False)
                    or not isinstance(history["entries"], list)
                    or not 1 <= len(history["entries"]) <= HISTORY_LIMIT):
                raise ValueError("incompatible history")
            entries = history["entries"]
            for entry in entries:
                if (not isinstance(entry, dict)
                        or set(entry) not in ({"timestamp", "metrics"},
                                              {"timestamp", "metrics", "release"})):
                    raise ValueError("invalid history entry")
                if "release" in entry:
                    validate_release(entry["release"])
                timestamp = entry["timestamp"]
                if not isinstance(timestamp, str):
                    raise ValueError("invalid history timestamp")
                parsed = datetime.datetime.fromisoformat(timestamp)
                if parsed.tzinfo is None or parsed.utcoffset() != datetime.timedelta(0):
                    raise ValueError("invalid history timestamp")
                validate_baseline({"schema_version": SCHEMA_VERSION, "status": "measured",
                                   "metrics": entry["metrics"], **current_identity},
                                  current_identity)
        validate_baseline({"schema_version": SCHEMA_VERSION, "status": "measured",
                           "metrics": metrics, **current_identity}, current_identity)
        entry = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 "metrics": metrics}
        if release is not None:
            validate_release(release)
            entry["release"] = release
        entries = (entries + [entry])[-HISTORY_LIMIT:]
        history = {"schema_version": 1, "identity": current_identity, "entries": entries}
        encoded = json.dumps(history, sort_keys=True, allow_nan=False) + "\n"
        if len(encoded.encode("utf-8")) > HISTORY_BYTES:
            raise ValueError("history too large")
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix="." + path.name + ".", delete=False) as stream:
            temp_name = stream.name
            stream.write(encoded)
        # Detect changes made by non-cooperating writers while the history was read.
        try:
            latest = path.lstat()
        except FileNotFoundError:
            latest = None
        def fingerprint(item):
            if item is None:
                return None
            return (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                    item.st_size, item.st_mtime_ns, item.st_ctime_ns)

        if fingerprint(latest) != fingerprint(info):
            raise ValueError("history changed during update")
        os.replace(temp_name, path)
        temp_name = None
        return entries
    finally:
        if temp_name is not None:
            os.unlink(temp_name)
        os.unlink(lock)


def validate_release(release):
    if (not isinstance(release, dict) or set(release) != {"version", "revision"}
            or not any(release.values())
            or any(value is not None and
                   (not isinstance(value, str) or not RELEASE_LABEL.fullmatch(value))
                   for value in release.values())):
        raise ValueError("invalid release")


def summarize_history(entries, tolerance):
    """Aggregate each release by median and compare consecutive observed groups."""
    groups = {}
    for entry in entries:
        release = entry.get("release", {"version": None, "revision": None})
        key = (release["version"], release["revision"])
        groups.setdefault(key, []).append(entry["metrics"])
    result = []
    previous = None
    for (version, revision), samples in groups.items():
        metrics = {name: statistics.median(sample[name] for sample in samples)
                   for name in METRICS}
        comparison = None
        if previous is not None:
            comparison = {
                "status": "pass" if compare_metrics(metrics, previous, tolerance) else "fail",
                "change_percent": {name: (metrics[name] / previous[name] - 1) * 100
                                   for name in METRICS},
            }
        result.append({"release": {"version": version, "revision": revision},
                       "samples": len(samples), "metrics": metrics,
                       "comparison": comparison})
        previous = metrics
    return {"aggregation": "median", "tolerance": tolerance, "groups": result}


def print_trend(entries, tolerance):
    """Print bounded, numeric trend summaries to stderr, preserving JSON stdout."""
    print("Benchmark history: %d sample(s), oldest to newest" % len(entries), file=sys.stderr)
    for name in METRICS:
        values = [entry["metrics"][name] for entry in entries]
        high = max(values)
        bars = "".join("▁▂▃▄▅▆▇█"[min(7, int(value / high * 7))] for value in values)
        if len(values) == 1:
            change = "no previous sample"
        else:
            previous = values[-2]
            ratio = values[-1] / previous
            change = ("regression" if ratio > 1 + tolerance else "within tolerance")
            change += ", previous=%g, change=%+.2f%%" % (previous, (ratio - 1) * 100)
        print("%s: %s latest=%g (%s)" % (name, bars, values[-1], change), file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON (the default)")
    parser.add_argument("--baseline", type=Path, help="compare against a prior JSON report")
    parser.add_argument("--history", type=Path,
                        help="append to a compatible local history (maximum 100 samples)")
    parser.add_argument("--trend", action="store_true",
                        help="print history trends to stderr (requires --history)")
    parser.add_argument("--version", help="release version label for this measurement")
    parser.add_argument("--revision", help="release revision label for this measurement")
    parser.add_argument("--tolerance", type=float, default=0.5,
                        help="allowed relative increase for each metric (default: 0.5)")
    args = parser.parse_args(argv)
    if args.trend and args.history is None:
        parser.error("--trend requires --history")
    release = None
    if args.version is not None or args.revision is not None:
        release = {"version": args.version, "revision": args.revision}
        try:
            validate_release(release)
        except ValueError:
            parser.error("version and revision must be short release labels")
    if not math.isfinite(args.tolerance) or not 0 <= args.tolerance <= 10:
        parser.error("tolerance must be finite and between 0 and 10")
    current_identity = identity()
    baseline = None
    if args.baseline is not None:
        try:
            with args.baseline.open("r", encoding="utf-8") as stream:
                data = stream.read(1048577)
            if len(data) > 1048576:
                raise ValueError("incompatible baseline")
            baseline = validate_baseline(json.loads(data), current_identity)
        except (OSError, UnicodeError, ValueError, RecursionError, OverflowError):
            print(json.dumps({"error": "invalid or incompatible baseline"}))
            return 2
    try:
        metrics = measure()
    except (OSError, RuntimeError, InvalidInput):
        print(json.dumps({"error": "benchmark could not be completed"}))
        return 2
    status = "measured" if baseline is None else (
        "pass" if compare_metrics(metrics, baseline, args.tolerance) else "fail")
    report = {"schema_version": SCHEMA_VERSION, "status": status, "metrics": metrics,
              **current_identity}
    if baseline is not None:
        report["tolerance"] = args.tolerance
    if release is not None:
        report["release"] = release
    if args.history is not None:
        try:
            entries = update_history(args.history, current_identity, metrics, args.baseline, release)
        except (OSError, UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
            print(json.dumps({"error": "invalid, incompatible or unwritable history"}))
            return 2
        report["history_summary"] = summarize_history(entries, args.tolerance)
        if args.trend:
            print_trend(entries, args.tolerance)
            print("Release groups (first observed order; medians):", file=sys.stderr)
            for group in report["history_summary"]["groups"]:
                release = group["release"]
                comparison = group["comparison"]
                print("  version=%s revision=%s n=%d %s %s" % (
                    release["version"] or "-", release["revision"] or "-",
                    group["samples"],
                    " ".join("%s=%g" % (name, group["metrics"][name]) for name in METRICS),
                    "first group" if comparison is None else
                    "%s %s" % (comparison["status"], " ".join(
                        "%s=%+.2f%%" % (name, comparison["change_percent"][name])
                        for name in METRICS))), file=sys.stderr)
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 1 if status == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
