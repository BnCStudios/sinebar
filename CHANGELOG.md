# Changelog

All notable changes to Sinebar are documented in this file.

## [Unreleased]

### Added

* **Proved or bounded (`src/bfs.zig`, `src/verify.zig`):** `BfsResult.proof()` returns `proved`, `bounded`, `vacuous`, `refuted`, or `unsound`, and `assertProved()` accepts only `proved`. `Model.required_sites`, or `.sites` in the `verify` DSL, names transitions and refusals that a search must hit, including actions that a `requires` guard disables. `verifyShadow` and `verifyWalks` collect sites across all walks, count a refusal only when the walk calls the refused action, and return `vacuous` when one is missed. The scenario runner exits with `5` when one is missed.
* **Certified symmetry reduction (`src/bfs.zig`):** Each `Model.canonicalize` result must be idempotent, and two states merge only if their next steps give the same multiset of canonical successors. With `max_stutter_steps` set, successor progress must match too. The check looks one step ahead, so a search that merged distinct states, including terminal states and states that differ only in fields a `canonicalView` hides, sets `symmetry_merges` and is `bounded`, not `proved`. A struct whose `canonicalView` skips unused storage, as in `SimNetwork`, can declare `concreteEql(*const T, *const T) bool` to compare all of its live state.
* **Lost replies (`src/conformance.zig`):** `LinearizabilityChecker` accepts calls with `response = null` when the spec has `stepIndeterminate`, without merging the rest of the history into one partition. `Operation.client` keeps program order at tied timestamps, and one client's calls may not overlap.
* **Liveness (`src/liveness.zig`):** `LivenessChecker` checks `eventually`, `always_eventually`, and `leads_to` under weak and strong fairness with iterative strongly connected components, and returns a replayable lasso. It rejects models with `canonicalize` or a `canonicalView` anywhere in `State`.
* **Power loss (`src/crash_oracle.zig`, `src/sim_io.zig`):** `atomic_write_bytes` tears unsynced writes inside 512-byte sectors, in order and reordered. A failed `fsync` loses its dirty pages for good, even if a retry succeeds. `SimIo` records directory syncs as `dir_fsync` and injects `EIO` with `syncs_until_eio`. The oracle rejects overflowing write ranges.
* **Transport fault layers (`src/layers.zig`):** `Stack` composes `Latency`, `DropPackets`, `Reorder`, `Duplicate`, and `RecordTrace` over `PacketQueue` or your own transport, without heap allocation. Each decision depends only on the root seed, the layer, and the packet, so the same seed and calls give the same trace digest on every platform. A recorded trace converts to a script that reproduces it, and `writeScript` returns `error.TraceIncomplete` when a fault layer sits below the recorder. Nested stacks number their layers and copies apart, reorder releases do not depend on how often you poll, and `stalledError` reports a held packet or copy that the transport refuses.
* **Fault-schedule minimizer (`src/schedule.zig`):** `minimizeSchedule` shrinks a failing seed and event list to a 1-minimal schedule with the same failure signature, and refuses runs it catches giving a different outcome. The result is one checksummed `sinebar.schedule.v2` line, holding the full failure signature, that `replaySchedule` runs again, reporting `reproduced`, `different_failure`, or `no_failure`. `FaultEvent` covers drops, reorders, delays, and task choices.
* **ext4 crash replay (`tools/dm-log-writes-replay.sh`):** Lists the FLUSH and FUA points of a Linux `dm-log-writes` log without root. With `--execute`, it replays the log onto a device or image and runs your check at each point.

### Changed

* **New enum cases:** `BfsStatus.unsound_symmetry`, `verify.Outcome.vacuous`, `scenario.ExitCode.vacuous`, `CrashOpKind.fsync_failed` and `dir_fsync_failed`, and three `LinearizabilityChecker` statuses. Exhaustive switches need them.
* **Stricter results:** An unsound `canonicalize` now fails. `Report.expectNoFailure` returns `error.RequiredSiteUnreached` when a declared property or site was never reached.
* **SBPP crash steps:** `makeSbppRecoveryStep` and `encodeSbppRecoveryStepInto` return `error.TornWriteUnsupported` for a torn state.
* **Nested paths in crash logs:** `SimIo` marks a create, rename, link, or delete below the directory handle as unsupported, so `CrashOracle` fails closed. Open the parent directory instead.
* **More operations in crash logs:** `SimIo` records `Dir.hardLink`, `Dir.symLink`, and each new directory, including a parent that `createFileAtomic` makes, as a `create`. Links keep their source path in `secondaryPath()`. A hard link sets `target_id` to the source directory; the others leave it 0. `CrashOp.follow_symlinks` and `CrashOp.is_directory` keep the link options, and a Windows `Dir.symLink` that may have failed partway marks the log incomplete.
* **`CrashState.durableOps()`:** It returns an iterator over durable operations only. The old slice also held writes that were lost or never synced.
* **`LinearizabilityChecker`:** `Operation.response` is `?u64`, and `Frame` has different fields.

## [0.2.0] - 2026-12-25

Typed effects, a model-checking DSL, automatic shrinking, simulated networks, and replayable verdicts for **Zig 0.17.1+** (#36 to #54).

### Added

* **Typed effects (`src/effects.zig`):** `Clock`, `Net`, `Fs`, and `Rng` service bundles checked at comptime by `validateServiceBundle`, with a bounded in-memory `TestLayer`. `zig build audit-effects` reports direct OS and `std.Io` calls outside the effects boundary (#51).
* **`verify` DSL and automatic shrinking (`src/verify.zig`, `src/auto_shrink.zig`):** `verify.model` declares states, actions, preconditions, and invariants. `verify`, `verifyShadow`, and `verifyWalks` check them, shrink any failure, and export it as SBTR (#52).
* **Scenario runner and replay files (`src/scenario.zig`, `src/replay.zig`):** `addScenarioRunner` and `zig build scenario -- --list`, `--test <name>`, or `--replay <path>`. A replay must reproduce its `sinebar.replay.v1` file byte for byte (#53).
* **Simulated network (`src/sim_net.zig`):** `SimNetwork` with partitions, drops, duplicates, reordering, and delays, plus per-node `VirtualClock` skew and drift through `NodeClockSkew` (#48).
* **Crash checks (`src/crash_oracle.zig`):** `CrashLog` records `SimIo` writes. `CrashOracle` checks recovery from every crash prefix without a completed `fsync`, then from bounded reorderings (#46, #50).
* **Linearizability and path costs:** `LinearizabilityChecker` checks concurrent histories without heap allocation. `BfsConfig.max_cost` and `Model.transitionCost` bound cumulative cost (#49).
* **Harness verdicts (`src/shadow_harness.zig`):** `verifyHarness` and `verifyFuzzHarness` require a planted bug to fail and the clean implementation to pass. `-Dsinebar-report=json` writes one `sinebar.harness_verdict.v2` NDJSON line per verdict, and `replayVerdictJson` replays the embedded trace (#47, #50).
* **Module contracts (`src/contract.zig`):** `verifyContract`, comptime layout assertions, `addContractAudit`, and `addAttestedContractAudit`, which attests freestanding compiles (#36, #37, #38, #50).
* **Build audits:** `addCAbiAudit` compares C headers, struct layouts, and exports with a static library. `addNoCommentsAudit` rejects comments, with an optional `.allow` list (#41, #45, #50).
* **Fast lane:** `zig build test-fast`, `-Dtest-filter`, `check-rules`, `audit-debug`, `check-32bit`, and `addFastTest` for consumers. A filter that matches nothing fails (#50).
* **Shrinking detail:** `ShrinkResult.isMinimal` and `search_truncated` show when a search stopped early. `Sut.failureTriggerId` and `ShrinkConfig.require_same_trigger` separate bugs that share a signature (#50, #53).
* **Diagnostics:** Schema mismatches report both hashes, cross-binary results keep the last 4 KiB of child stderr, and sensitivity reports list fields that never varied (#50).
* **BFS helpers:** `Model.witnessIsRejected` classifies witnesses, and `replayEnabledTrace` also requires every replayed action to be enabled (#40, #53).
* **Examples:** `examples/protocol_framing.zig`, `examples/effects_service.zig`, `examples/verify_dsl.zig`, and `examples/harness_failure_report.zig`.

### Changed

* **`BfsStatus` gained `cost_exceeded` and `positive_cost_cycle`.** Exhaustive switches over it need both cases (#49).
* **`addAuditMatrix` runs optimized native legs only after Debug passes.** `.prerequisites` hold back every leg, including Debug (#50).
* **Sensitivity reports are labelled `comparator_coverage`,** which is what they measure (#50).

### Fixed

* `canonicalHash` and `canonicalOrder` now compile for vectors (#50).

## [0.1.1] - 2026-12-08

Feature, diagnostics, security-hardening, and modularity release for **Zig 0.17.1+**.

### Added

* **BFS Symmetry Reduction, Properties & Witness Corpus (`src/bfs.zig`, `src/hash.zig`):**
  * Opt-in `Model.canonicalize(*State)` symmetry reduction, `SymId(tag)` / `canonicalizeSymIds`, and `sortCanonicalPool` for collapsing symmetric state-space permutations while preserving concrete counterexample replayability (#19).
  * First-class `sometimes_*` and `reachable_*` milestone properties on `BfsModelChecker` with shortest concrete witness traces, `PropertyWitness`, `expectAllPropertiesReached`, and canonical property-invariance enforcement (#33, #34).
  * Opt-in `BfsConfig.record_witness_corpus` / `max_witness_buckets` synthesizing `WitnessEntry` corpora across reached properties, `(ActionTag, accepted/rejected)` transitions, terminal states, and `Model.witnessBucket` buckets (#34).
* **Shadow Testing, Corpus Replay & Projection Sensitivity (`src/shadow.zig`):**
  * Zero-allocation `PropertyTracker(Model)`, `CorpusConfig`, `CorpusRunResult`, and `ShadowRunner.runTraceObserving`, plus `ShadowRunner.runCorpus` with per-step OOM sweeping (allocating a step-copy buffer via the caller's allocator when sweeping nonempty witnesses) and `require_all_properties` enforcement (#34).
  * Comptime projection-field perturbation audit (`ShadowRunner.auditSensitivity` / `auditSensitivityWithConfig`) with `AuditProfile.deep` nested-leaf sweeps to detect dead or unobserved projection fields (#31).
  * Model-side `StepFaultReader` and scheduled vs. reached `FaultCoverage` counters in `RunSummary` (#25).
  * Array-descending default `mismatchId`, buffer-backed `checkInvariants`/`mismatchId` scratch buffers, `fuzz_bounds` action hints, and expected vs. projected `mismatch_detail` diffs (#23, #24).
* **Offline Trace Conformance & Bounded SBTR Decoding (`src/conformance.zig`, `src/trace.zig`):**
  * Zero-allocation offline `SBTR` trace conformance runner (`TraceConformanceChecker`, `checkSteps`, `checkSbtrBytes`) validating captured traces against `PureModel` (#27).
  * Checked decoded-memory budget before `SBTR` slice allocation with streaming validation preserved for inputs beyond the materialized budget (#32).
* **Environment, `SBPP` Conformance & Diagnostics (`src/sim_io.zig`, `src/sbpp.zig`, `src/shrink.zig`):**
  * Declarative `SimIo` `HostPolicy` for deterministic insecure-mode fault injection (injecting `0755`/`0644` by default to test `0700`/`0600` enforcement) and loopback-only bind guards (#20).
  * Language-neutral `SBPP` (`sinebar-pipe/1`) golden wire conformance vectors in `vectors/sbpp_v1.json` (#22).
  * Human-readable `format()`, zero-allocation `writeSummary()`, and `writeJson()` diagnostics across `bfs`, `shadow`, `shrink`, `trace`, and `conformance`, plus `action_seed`/`shadow_seed` telemetry and `ShrinkResult` alternate-failure tracking (`alternate_failures_seen`, `first_alternate_signature`) (#21, #28, #29, #30).

### Changed

* **Capability Module Split (`src/sim_io.zig`, `src/fault_stream.zig`, `src/sbpp.zig`):** Extracted `SimIo`/`HostPolicy`, `FaultReader`/`FaultWriter`, and the `SBPP` wire codec/process driver into dedicated modules with per-module `zig build test-<mod>` targets and 100% backwards-compatible public re-exports (#26).

## [0.1.0] - 2026-12-06

Initial public release for **Zig 0.17.1+** with zero external dependencies and lazy, test-only integration.

### Added

* **Deterministic Environment & Fault Injection (`src/env.zig`, `src/poisons.zig`):**
  * `Env`, dual-clock `VirtualClock` (`mono_ns` + signed `wall_ns`), `StepOdometer`, `StepFailingAllocator`, and `checkAllAllocationFailures` re-export.
  * Composable, chainable `StepFaultPlan` builders (`withClockDeltas`, `andClock`, `andMonoDelta`, `andWallDelta`, `andOom`, `andStreamFault`, `andChannelStreamFault`, `andDiskFault`) supporting directional and multi-fault stream plans.
  * `FaultReader`, `FaultWriter`, and `SimIo` (`std.Io` virtual-clock adapter).
  * Deterministic hostile-input poison pools and fuzz-byte decoders (`f32`/`f64`, integers, UTF-8, and byte frames).
* **Canonical Hashing, `SBTR` Traces & Bounded BFS (`src/hash.zig`, `src/trace.zig`, `src/bfs.zig`):**
  * Padding-free, fail-closed `canonicalHash` / `canonicalEql` with `canonicalView()` hook support.
  * Versioned binary `SBTR` trace codec (`encodeTrace`, `decodeTrace`), total infallible `decodeFuzzBytes`, human-readable trace formatting, standalone `.zig` regression test emission, and `TraceStep.init` / `TraceStep.withFault`.
  * `BfsModelChecker` with exact collision-safe state deduplication, `inv_*` / `checkInvariants` / two-state `checkTransition`, terminal state and livelock/stutter detection, `min_depth_reached` coverage floor, and fault-aware `replayTrace`.
* **Two-Tier Shadow Testing & Signature-Locked Shrinking (`src/shadow.zig`, `src/shrink.zig`):**
  * `ShadowRunner` stepping pure models alongside mutable SUTs with paired `initNearLimit`, error/OOM rollback parity, `sut_clock_mutation` enforcement, state-guided `runGuided`, `std.testing.fuzz` bridge (`fuzzTestOne`), independent `ShadowConfig.model_allocator`, and optional `Model.init(allocator)` / `Model.deinit` lifecycle hooks.
  * Fixpoint signature-locked trace and payload shrinker (`shrinkTrace`) preserving `(failure_kind, origin, oom_injected, failed_invariant_id, error_code, expected_error_code, exit_code)` with optional enum/union tag shrinking and `rejected_other_signature` telemetry.
* **Differential Testing & Out-of-Process `SBPP` Driver (`src/diff.zig`):**
  * In-process `DifferentialOracle` with `.bit_exact` and `.ulp` (`ulpDistanceF32` / `ulpDistanceF64`) tolerances.
  * Crash-safe `SBPP` (`sinebar-pipe/1`) cross-binary driver (`SbppDriver` / `SbppChild`) with startup/step watchdogs, `behavioralSignature` / `behavioralClassifier`, and `shrinkCrossBinaryFailureWithClassifier`.
* **Build Matrix & Self-Auditing Tooling (`build.zig`, `tools/audit_tool.zig`, `examples/`):**
  * Caller-owned `addAuditMatrix` across `Debug`, `ReleaseSafe`, and `ReleaseFast` with `.modes`, `.make_imports`, `.configure_module`, `.cross_targets`, and `.profile` (`activeAuditProfile()`).
  * Per-module `zig build test-<mod>`, `zig build audit-map`, `zig build audit-boundaries`, and offline lazy-dependency `examples/consumer_smoke/` verification.
