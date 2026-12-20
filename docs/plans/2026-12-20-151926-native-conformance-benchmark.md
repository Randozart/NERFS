---
schema: "codex-work-plan/v1"
created_at: "2026-12-20T15:19:26+01:00"
timezone: "Europe/Amsterdam"
status: "completed"
baseline_commit: "d52b72782b5f1e9f199af7f5c4005ab69bcb16fc"
supersedes: []
superseded_by: []
related: []
---

# native-conformance-benchmark

## Purpose

Establish a repeatable mounted filesystem workload and baseline.

## Approach and alternatives

Reuse the focused QEMU smoke with an opt-in benchmark and a standalone script. Measure wall time excluding setup, check every outcome, and report process memory where observable.

- A host-side microbenchmark cannot exercise FUSE or the native storage round trip.

## Scope and documentation

Baseline d52b727. Disposable native graph fixture, syscall correctness and latency under serial and concurrent activity.

## Verification

- Run the focused guest with benchmark enabled, inspect metrics and run source-bound repository gates.

## Results and evidence

Record actual outcomes, affected contracts/docs, commits and evidence links as work completes.

## Change history

- 2026-12-20T15:19:26+01:00 — Plan created before implementation.

- 2026-12-20T15:24:00+01:00 — Added opt-in mounted benchmark for bounded 4 KiB files, serial and concurrent reads, fsync, enumeration and rename. Reports latency, throughput and process memory in JSON. Local driver sanity check passed. Guest and final repository evidence remain external.

- 2026-12-20T15:27:23+01:00 — The focused QEMU run passed and emitted all four metric groups. Recorded the run configuration and measured baseline in vm/README.md. Adapter RSS sampling was added after the guest was staged and has no baseline value in the table.
