"""Summarize completed login transactions and sampled container CPU."""

import csv
import math
import sys
from pathlib import Path

folder, db, replica, flow, threads = sys.argv[1:]
folder = Path(folder)
with (folder / "results.jtl").open() as stream:
    rows = [
        row for row in csv.DictReader(stream)
        if row["label"] == "login"
        and row["responseMessage"].startswith("Number of samples in transaction :")
    ]
if not rows:
    sys.exit("JMeter recorded no completed login transactions")
elapsed = sorted(int(row["elapsed"]) for row in rows)
start = min(int(row["timeStamp"]) for row in rows)
end = max(int(row["timeStamp"]) + int(row["elapsed"]) for row in rows)
success = sum(row["success"] == "true" for row in rows)
with (folder / "cpu.csv").open() as stream:
    samples = [tuple(map(int, row)) for row in csv.reader(stream)]
if not samples:
    sys.exit("JMeter run has no database CPU samples")
# Pick counter samples nearest the first and last transaction timestamps.
first = min(samples, key=lambda s: abs(s[0] - start))
last = min(samples, key=lambda s: abs(s[0] - end))
if first[0] >= last[0]:
    sys.exit("Insufficient database CPU samples over the login window")
cpu = [round((last[i] - first[i]) / ((last[0] - first[0]) * 10000), 2) for i in (1, 2)]
percentiles = [elapsed[math.ceil(p * len(rows)) - 1] for p in (0.50, 0.95, 0.99)]
throughput = round(success * 1000 / max(end - start, 1), 3)
error_pct = round(100 * (len(rows) - success) / len(rows), 4)
with (folder.parent / "summary.csv").open("a", newline="") as stream:
    csv.writer(stream).writerow([
        db, replica, flow, threads, throughput, *percentiles, error_pct, *cpu
    ])
