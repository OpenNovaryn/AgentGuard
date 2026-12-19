"""Measure throughput and detection on a deterministic, synthetic local corpus."""

import argparse
import json
import tempfile
import tracemalloc
from pathlib import Path
from statistics import median
from time import perf_counter

from agentguard.config import Settings
from agentguard.engine.runner import scan


def run(files: int, trials: int) -> dict[str, float | int]:
    expected = {(f"input-{i:05}.txt", "AG-SEC-005") for i in range(0, files, 10)}
    times = []
    peak = 0
    actual: set[tuple[str, str]] = set()
    with tempfile.TemporaryDirectory(prefix="agentguard-bench-") as directory:
        target = Path(directory)
        for i in range(files):
            name = f"input-{i:05}.txt"
            content = (
                'DB_PASSWORD="' + "Training-Only_27." + '"\n'
                if i % 10 == 0
                else "Local example without credentials.\n"
            )
            (target / name).write_text(content, encoding="utf-8")
        for trial in range(trials + 1):
            tracemalloc.start()
            start = perf_counter()
            try:
                result = scan(target, settings=Settings(fail_on=None, max_findings=files))
                elapsed = perf_counter() - start
                _, memory = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            if result.coverage.files != files or result.exit_code:
                raise RuntimeError("Fixture was not fully scanned.")
            if trial:
                times.append(elapsed)
                peak = max(peak, memory)
            actual = {(f.path, f.rule.id) for f in result.findings}
    seconds = median(times)
    tp = len(actual & expected)
    return {
        "files": files,
        "trials": trials,
        "median_seconds": round(seconds, 4),
        "files_per_second": round(files / seconds, 1),
        "peak_python_bytes": peak,
        "precision": tp / len(actual) if actual else 0.0,
        "recall": tp / len(expected),
        "false_positive_findings": len(actual - expected),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=500)
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()
    if not 10 <= args.files <= 4000 or not 1 <= args.trials <= 10:
        parser.error("use 10–4000 files and 1–10 trials")
    print(json.dumps(run(args.files, args.trials), indent=2))


if __name__ == "__main__":
    main()
