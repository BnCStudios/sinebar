# AGENTS.md

Sinebar is a Zig testing library for deterministic simulation, state exploration, and failure shrinking. This file points to the code. If the two disagree, trust the code.

## Commands

Use Zig 0.17.1 or newer. Run from the repository root.

| Command | What it does |
| :--- | :--- |
| `zig fmt --check .` | Check formatting |
| `zig build check-rules` | Check formatting, module boundaries, and the no-comments rule |
| `zig build test-fast -Dtest-filter=<text>` | Run matching unit tests in Debug |
| `zig build test-<module>` | Run one module's tests, for example `test-bfs` |
| `zig build test -j2 --summary all` | Run unit tests, tool tests, and examples |
| `zig build audit -j2 --summary all` | Run the full Debug, ReleaseSafe, and ReleaseFast matrix |
| `zig build audit-map` | Print every Zig file with its test step and line counts |
| `zig build --help` | List every step and option |

Before you push, run `zig fmt --check .`, `test`, and `audit`. The `.githooks/pre-push` hook also runs `audit`. A `-Dtest-filter` that matches no test fails, and `audit` rejects the option.

## Boundaries

`zig build check-rules` enforces the first four. The rules are in `tools/audit_tool.zig` and `build.zig`.

- **No dependencies:** `.dependencies` in `build.zig.zon` stays empty.
- **No comments:** Zig files in `src`, `examples`, and `tools`, plus `build.zig`, contain no `//`, `///`, or `//!` comments.
- **OS access is sealed in `src/`:** Among `src/` modules, only those in `sealed_os_modules` (`src/sim_io.zig` and `src/sbpp.zig`) may use OS APIs such as `std.posix` or `std.process` outside tests. This rule does not cover `tools/` and `examples/`, which may use OS APIs outside tests.
- **Pure modules stay freestanding:** List each new pure `src/` module in `pure_freestanding_paths` in `build.zig`. `zig build check-pure-freestanding` compiles them.
- **Test steps are listed twice:** When you add a `src/` module, update `module_test_specs` in both `build.zig` and `tools/audit_tool.zig`. The second list maps files to steps for `audit-map`.
- **Saved formats are versioned:** SBTR traces, SBPP frames, replay files, verdicts, and schedule descriptors are read back later. Do not change a format without changing its version.

## Where to look

| Topic | Code |
| :--- | :--- |
| Public API | `src/root.zig` |
| Build helpers for consumers | `build.zig`, used in `examples/consumer_smoke/build.zig` |
| Faults, clocks, allocators | `src/env.zig`, `src/fault_stream.zig`, `src/poisons.zig` |
| Simulated I/O, crashes, network | `src/sim_io.zig`, `src/crash_oracle.zig`, `src/sim_net.zig` |
| ext4 crash replay from `dm-log-writes` | `tools/dm-log-writes-replay.sh`, `tools/dm_log_writes_tests.zig` |
| Transport fault layers | `src/layers.zig` |
| State exploration and hashing | `src/bfs.zig`, `src/hash.zig` |
| Liveness and fairness | `src/liveness.zig` |
| Model DSL | `src/verify.zig`, `examples/verify_dsl.zig` |
| Shadow tests and verdicts | `src/shadow.zig`, `src/shadow_harness.zig` |
| Shrinking | `src/shrink.zig`, `src/auto_shrink.zig`, `src/schedule.zig` |
| Traces and conformance | `src/trace.zig`, `src/conformance.zig` |
| Scenarios and replay files | `src/scenario.zig`, `src/replay.zig` |
| Differential tests and SBPP | `src/diff.zig`, `src/sbpp.zig`, `vectors/sbpp_v1.json` |
| Effects and contracts | `src/effects.zig`, `src/contract.zig` |
| CI | `.github/workflows/ci.yml` |

See `README.md` for usage, `CHANGELOG.md` for changes, and `SECURITY.md` for reporting vulnerabilities.
