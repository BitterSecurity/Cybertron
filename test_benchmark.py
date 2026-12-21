import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import benchmark


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.identity = benchmark.identity()
        self.metrics = {"median_wall_seconds": 2.0, "max_traced_peak_bytes": 1000}
        self.baseline = {"schema_version": 1, "status": "measured",
                         "metrics": self.metrics.copy(), **self.identity}

    def test_relative_regressions_and_boundary(self):
        for metrics, expected in [
            ({"median_wall_seconds": 3.0, "max_traced_peak_bytes": 1500}, True),
            ({"median_wall_seconds": 3.01, "max_traced_peak_bytes": 1000}, False),
            ({"median_wall_seconds": 1.0, "max_traced_peak_bytes": 1501}, False),
            ({"median_wall_seconds": 1.0, "max_traced_peak_bytes": 999}, True),
        ]:
            with self.subTest(metrics=metrics):
                self.assertEqual(benchmark.compare_metrics(metrics, self.metrics, 0.5), expected)

    def test_comparability_and_invalid_metrics(self):
        self.assertEqual(benchmark.validate_baseline(self.baseline, self.identity), self.metrics)
        changes = [
            ("schema_version", 2), ("schema_version", True), ("status", "invalid"),
            ("benchmark", "other"), ("workload", {}), ("runtime", {}),
            ("metrics", {}),
            ("metrics", {"median_wall_seconds": 0, "max_traced_peak_bytes": 1}),
            ("metrics", {"median_wall_seconds": float('nan'), "max_traced_peak_bytes": 1}),
            ("metrics", {"median_wall_seconds": True, "max_traced_peak_bytes": 1}),
            ("metrics", {"median_wall_seconds": 1, "max_traced_peak_bytes": 1, "extra": 1}),
        ]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                report = copy.deepcopy(self.baseline)
                report[key] = value
                with self.assertRaises(ValueError):
                    benchmark.validate_baseline(report, self.identity)
        for status in ("pass", "fail"):
            report = dict(self.baseline, status=status)
            self.assertEqual(benchmark.validate_baseline(report, self.identity), self.metrics)

    def invoke(self, argv, metrics=None):
        output = io.StringIO()
        with mock.patch.object(benchmark, "measure", return_value=metrics or self.metrics), \
                contextlib.redirect_stdout(output):
            code = benchmark.main(argv)
        return code, json.loads(output.getvalue())

    def test_json_measured_and_baseline_results(self):
        code, report = self.invoke(["--json"])
        self.assertEqual((code, report["schema_version"], report["status"]), (0, 1, "measured"))
        self.assertEqual(report["metrics"], self.metrics)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            for metrics, expected_code, expected_status in [
                (self.metrics, 0, "pass"),
                ({"median_wall_seconds": 2.21, "max_traced_peak_bytes": 1000}, 1, "fail"),
            ]:
                with self.subTest(status=expected_status):
                    code, result = self.invoke(["--json", "--baseline", str(path),
                                                "--tolerance", "0.1"], metrics)
                    self.assertEqual((code, result["status"]), (expected_code, expected_status))
                    self.assertEqual(result["tolerance"], 0.1)
                    self.assertNotIn(directory, json.dumps(result))

    def test_invalid_baselines_do_not_measure_or_disclose_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private.json"
            for data in ("not json", json.dumps(dict(self.baseline, benchmark="other"))):
                path.write_text(data, encoding="utf-8")
                output = io.StringIO()
                with mock.patch.object(benchmark, "measure") as measure, contextlib.redirect_stdout(output):
                    code = benchmark.main(["--baseline", str(path)])
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(output.getvalue()), {"error": "invalid or incompatible baseline"})
                self.assertNotIn(directory, output.getvalue())
                measure.assert_not_called()
            path.unlink()
            code, result = self.invoke(["--baseline", str(path)])
            self.assertEqual(code, 2)
            self.assertNotIn(directory, json.dumps(result))

    def test_history_trend_preserves_json_and_baseline_status(self):
        with tempfile.TemporaryDirectory() as directory:
            history = Path(directory) / "history.json"
            baseline = Path(directory) / "baseline.json"
            baseline.write_text(json.dumps(self.baseline), encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code, first = self.invoke(["--history", str(history), "--trend"])
                self.assertEqual((code, first["status"]), (0, "measured"))
                code, second = self.invoke(
                    ["--history", str(history), "--trend", "--baseline", str(baseline),
                     "--tolerance", "0.1"],
                    {"median_wall_seconds": 3.0, "max_traced_peak_bytes": 1000})
            self.assertEqual((code, second["status"]), (1, "fail"))
            self.assertEqual(len(json.loads(history.read_text())["entries"]), 2)
            self.assertIn("no previous sample", stderr.getvalue())
            self.assertIn("regression, previous=2, change=+50.00%", stderr.getvalue())
            self.assertIn("max_traced_peak_bytes", stderr.getvalue())

    def test_history_retention_and_incompatible_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.json"
            entry = {"timestamp": "2026-01-01T00:00:00+00:00", "metrics": self.metrics}
            history = {"schema_version": 1, "identity": self.identity,
                       "entries": [entry] * benchmark.HISTORY_LIMIT}
            path.write_text(json.dumps(history), encoding="utf-8")
            code, _ = self.invoke(["--history", str(path)])
            self.assertEqual(code, 0)
            result = json.loads(path.read_text())
            self.assertEqual(len(result["entries"]), benchmark.HISTORY_LIMIT)
            self.assertNotEqual(result["entries"][-1]["timestamp"], entry["timestamp"])
            for content in (
                "not json",
                '{"schema_version":1,"schema_version":1}',
                json.dumps(dict(history, identity=dict(self.identity, runtime={}))),
                json.dumps(dict(history, entries=[dict(entry, metrics={})])),
                json.dumps(dict(history, entries=[dict(entry, timestamp="not a date")])),
                json.dumps(dict(history, entries=[entry] * (benchmark.HISTORY_LIMIT + 1))),
                "x" * (benchmark.HISTORY_BYTES + 1),
            ):
                with self.subTest(content=content[:60]):
                    path.write_text(content, encoding="utf-8")
                    code, result = self.invoke(["--history", str(path)])
                    self.assertEqual(code, 2)
                    self.assertIn("error", result)
                    self.assertEqual(path.read_text(), content)

    def test_history_refuses_path_collisions_and_locked_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline = root / "baseline.json"
            content = json.dumps(self.baseline)
            baseline.write_text(content, encoding="utf-8")
            hardlink = root / "hardlink.json"
            hardlink.hardlink_to(baseline)
            symlink = root / "symlink.json"
            symlink.symlink_to(baseline)
            for path in (baseline, hardlink, symlink):
                with self.subTest(path=path):
                    code, _ = self.invoke(["--baseline", str(baseline), "--history", str(path)])
                    self.assertEqual(code, 2)
                    self.assertEqual(baseline.read_text(), content)
            locked = root / "history.json"
            lock = root / "history.json.lock"
            lock.write_text("unrelated", encoding="utf-8")
            code, _ = self.invoke(["--history", str(locked)])
            self.assertEqual(code, 2)
            self.assertEqual(lock.read_text(), "unrelated")
            self.assertFalse(locked.exists())
            code, _ = self.invoke(["--history", str(symlink)])
            self.assertEqual(code, 2)
            self.assertEqual(baseline.read_text(), content)

    def test_release_groups_aggregate_legacy_and_compare(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.json"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.invoke(["--history", str(path)])
                self.invoke(["--history", str(path), "--version", "1.0", "--revision", "abc"],
                            {"median_wall_seconds": 4.0, "max_traced_peak_bytes": 1000})
                self.invoke(["--history", str(path), "--version", "2.0", "--revision", "def"],
                            {"median_wall_seconds": 4.0, "max_traced_peak_bytes": 2000})
                code, report = self.invoke(
                    ["--history", str(path), "--version", "1.0", "--revision", "abc",
                     "--trend", "--tolerance", "0.1"],
                    {"median_wall_seconds": 2.0, "max_traced_peak_bytes": 1000})
            self.assertEqual(code, 0)
            groups = report["history_summary"]["groups"]
            self.assertEqual([g["release"]["version"] for g in groups], [None, "1.0", "2.0"])
            self.assertEqual(groups[1]["samples"], 2)
            self.assertEqual(groups[1]["metrics"]["median_wall_seconds"], 3.0)
            self.assertEqual(groups[1]["comparison"]["status"], "fail")
            self.assertAlmostEqual(groups[1]["comparison"]["change_percent"]["median_wall_seconds"], 50)
            self.assertIn("version=1.0 revision=abc n=2", stderr.getvalue())
            self.assertEqual(json.loads(path.read_text())["entries"][0].keys(),
                             {"timestamp", "metrics"})

    def test_release_validation_and_runtime_mismatch_preserve_history(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.json"
            self.invoke(["--history", str(path), "--revision", "abc"])
            history = json.loads(path.read_text())
            history["identity"]["runtime"]["machine"] = "other-machine"
            content = json.dumps(history)
            path.write_text(content)
            code, _ = self.invoke(["--history", str(path), "--version", "2"])
            self.assertEqual(code, 2)
            self.assertEqual(path.read_text(), content)
            for label in ("", "../bad", "x" * 129, "bad\\nlabel"):
                with self.subTest(label=label), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        benchmark.main(["--version", label])
                    self.assertEqual(error.exception.code, 2)

    def test_trend_requires_history(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            benchmark.main(["--trend"])
        self.assertEqual(error.exception.code, 2)

    def test_synthetic_measurement_runs_comparator_with_bounded_fixture(self):
        calls = []

        def compare(first, second):
            self.assertNotEqual(first, second)
            a, b = sorted(first.iterdir()), sorted(second.iterdir())
            self.assertEqual(len(a), benchmark.FILES)
            self.assertEqual([p.name for p in a], [p.name for p in b])
            for left, right in zip(a, b):
                self.assertEqual(left.read_bytes(), right.read_bytes())
                self.assertEqual(left.stat().st_size, benchmark.FILE_BYTES)
            calls.append(None)
            return {"status": "same", "counts": {"same": benchmark.FILES}}

        with mock.patch.object(benchmark, "compare_directories", side_effect=compare):
            metrics = benchmark.measure()
        self.assertEqual(len(calls), benchmark.RUNS)
        self.assertEqual(set(metrics), set(benchmark.METRICS))
        self.assertTrue(all(value >= 0 for value in metrics.values()))


if __name__ == "__main__":
    unittest.main()
