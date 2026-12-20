# SPDX-License-Identifier: GPL-2.0-only
"""Measure and verify a native graph workload in a disposable directory."""

import argparse
import json
import os
import platform
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import repeat
from pathlib import Path

FILES = 12
PAYLOAD = bytes(range(256)) * 16
ROUNDS = 8


def create_file(path):
    """Create one exact-size native file and commit its bytes."""
    with path.open("xb", buffering=0) as writer:
        if writer.write(PAYLOAD) != len(PAYLOAD):
            raise RuntimeError("short native write")
        os.fsync(writer.fileno())


def inspect_file(path):
    """Verify Linux metadata and positioned reads, including EOF."""
    with path.open("rb", buffering=0) as reader:
        fd = reader.fileno()
        if os.fstat(fd).st_size != len(PAYLOAD):
            raise RuntimeError("incorrect native file size")
        if os.pread(fd, len(PAYLOAD), 0) != PAYLOAD:
            raise RuntimeError("native bytes differ")
        if os.pread(fd, 16, len(PAYLOAD) - 7) != PAYLOAD[-7:]:
            raise RuntimeError("incorrect short read at EOF")
        if os.pread(fd, 1, len(PAYLOAD)):
            raise RuntimeError("read beyond EOF")


def update_file(path):
    """Write and sync an existing file without changing its size."""
    with path.open("r+b", buffering=0) as writer:
        if writer.write(PAYLOAD) != len(PAYLOAD):
            raise RuntimeError("short native update")
        os.fsync(writer.fileno())


def timed(job, argument):
    """Measure one completed operation, including its correctness checks."""
    start = time.perf_counter_ns()
    job(argument)
    return time.perf_counter_ns() - start


def measure(job, arguments, workers):
    """Return latency percentiles and aggregate throughput for one workload."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        start = time.perf_counter_ns()
        samples = sorted(pool.map(timed, repeat(job), arguments))
        elapsed = (time.perf_counter_ns() - start) / 1e9
    return {
        "workers": workers,
        "operations": len(samples),
        "wall_seconds": round(elapsed, 6),
        "operations_per_second": round(len(samples) / elapsed, 2),
        "p50_ms": round(samples[(len(samples) - 1) // 2] / 1e6, 3),
        "p95_ms": round(samples[(95 * len(samples) + 99) // 100 - 1] / 1e6, 3),
    }


def process_memory(pid):
    """Return current and high-water RSS in KiB when procfs exposes them."""
    try:
        lines = (Path("/proc") / str(pid) / "status").read_text().splitlines()
    except OSError:
        return {}
    return {line.split(":")[0]: int(line.split()[1])
            for line in lines if line.startswith(("VmRSS:", "VmHWM:"))}


def adapter_memory(launcher):
    """Sample the mount subprocess separately from the native launcher."""
    task = Path("/proc") / str(launcher) / "task" / str(launcher)
    try:
        children = (task / "children").read_text().split()
    except OSError:
        return []
    return [process_memory(pid) for pid in children]


def run_workload(root):
    """Measure one isolated namespace and verify file operations end to end."""
    with tempfile.TemporaryDirectory(prefix="nerfs-bench-", dir=root) as directory:
        work = Path(directory)
        paths = tuple(work / f"file-{index:02d}" for index in range(FILES))
        results = {"create_and_fsync": measure(create_file, paths, 1)}
        if sorted(os.listdir(work)) != [path.name for path in paths]:
            raise RuntimeError("directory enumeration differs from created names")
        results["read_serial"] = measure(inspect_file, paths * ROUNDS, 1)
        results["read_concurrent"] = measure(inspect_file, paths * ROUNDS, 4)
        results["rewrite_and_fsync"] = measure(update_file, paths, 4)
        verify_rename(work, paths[0])
    return results


def verify_rename(work, source):
    """Check atomic rename, old-name removal and the new file's exact bytes."""
    renamed = work / "renamed"
    source.rename(renamed)
    inspect_file(renamed)
    try:
        source.stat()
    except FileNotFoundError:
        return
    raise RuntimeError("old name survived rename")


def main():
    """Run against a supplied native graph directory and print one JSON report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--launcher-pid", type=int)
    args = parser.parse_args()
    metrics = run_workload(args.directory)
    print("NERFS_NATIVE_BENCHMARK " + json.dumps({
        "kernel": platform.release(),
        "file_bytes": len(PAYLOAD),
        "files": FILES,
        "metrics": metrics,
        "launcher_memory_kib": process_memory(args.launcher_pid) if args.launcher_pid else {},
        "adapter_memory_kib": adapter_memory(args.launcher_pid) if args.launcher_pid else [],
        "driver_memory_kib": process_memory(os.getpid()),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
