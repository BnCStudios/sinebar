# Sinebar

A Zig testing library for deterministic simulation, state exploration, and failure shrinking.

## What It Gives You

**Inject faults**

* Jump monotonic and wall clocks on demand.
* Fail a chosen allocation at a chosen step.
* Cut stream reads and writes short with `FaultReader` and `FaultWriter`.
* Run `std.Io` code on virtual time with `SimIo`, and set what the host allows with `HostPolicy`.
* Check recovery from unsynced, torn, and reordered writes with `CrashOracle`.
* Partition, drop, delay, duplicate, and reorder messages with `SimNetwork`.
* Skew each node's clock with `NodeClockSkew`.
* Feed hostile floats, integers, and UTF-8 from `poisons`.

**Explore states**

* Visit reachable states and check `inv_*` invariants with `BfsModelChecker`. It is exhaustive only if it stays within its limits.
* Check each step against the one before it with `checkTransition`.
* Find deadlocks and livelocks.
* Require milestones with `sometimes_*`, `reachable_*`, and `required_sites`.
* Reject bounded or vacuous searches with `assertProved`.
* Merge symmetric states with `Model.canonicalize`.
* Check `eventually`, `always_eventually`, and `leads_to` under fairness with `LivenessChecker`.
* Fail a search that stops too shallow by setting `min_depth_reached`.
* Write a model as states, actions, and invariants with `sinebar.verify.model` ([example](examples/verify_dsl.zig)).

**Test your implementation**

* Step a reference model beside your code with `ShadowRunner`.
* Prove that a harness catches a planted bug with `verifyHarness`.
* Replay saved model states against your code with `runCorpus`.
* Find state fields that your comparison ignores with `auditSensitivity`.
* Connect a model to `std.testing.fuzz` with `fuzzTestOne`.
* Pass `Clock`, `Net`, `Fs`, and `Rng` as one checked bundle and run it in memory ([example](examples/effects_service.zig)).
* List direct OS and `std.Io` calls with `zig build audit-effects -- <absolute-path>` in a Sinebar checkout.

In a shadow test, `Sut.init` and `Sut.step` must only read `env.clock`. Move time through `TraceStep.fault_plan`.

**Shrink and replay failures**

* Shrink a failing trace while keeping the same failure signature with `shrinkTrace`.
* Save a trace as a versioned `.sbtr` file or a runnable `.zig` test.
* Limit the memory used to decode a trace with `decodeTraceWithBudget`.
* Check recorded traces offline with `TraceConformanceChecker`.

**Compare and audit builds**

* Compare two implementations bit for bit, or within a ULP bound, with `DifferentialOracle`.
* Compare against another program over the `SBPP` protocol with `SbppDriver` ([wire vectors](vectors/sbpp_v1.json)).
* Test in `Debug`, `ReleaseSafe`, and `ReleaseFast` from one build step.
* Check module contracts, C ABI exports, and comment rules from your own build.
* Assert wire and memory layouts at comptime with `assertWireLayout`.
* Keep Sinebar out of release builds by adding it as a lazy, test-only dependency.

## Quick Start

Status: `v0.2.0`. Minimum toolchain: **Zig 0.17.1+**. Zero external dependencies.

In a clone of this repository:

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/pre-push
zig build test-fast
zig build test
zig build audit
```

`test-fast` compiles Debug only. Add `-Dtest-filter=<text>` to it, or to a `test-<module>` step, to run matching tests. A filter that matches nothing fails. `audit` compiles ReleaseSafe and ReleaseFast only after the cheap checks and Debug pass.

## Lazy Dependency Integration (Zig 0.17.1+)

Fetch a pinned commit or tag once:

```bash
zig fetch --save=sinebar git+https://github.com/BnCStudios/sinebar#<commit-or-tag>
```

Then add `.lazy = true` to the generated `build.zig.zon` entry, and keep any `zig-pkg/` directory out of git. Builds that leave the audit option off never download Sinebar:

```zig
pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const enable_audit = b.option(bool, "enable-audit", "Run Sinebar audit matrix") orelse false;

    const audit_step = b.step("audit", "Run verification matrix");
    if (!enable_audit) {
        audit_step.dependOn(&b.addFail("pass -Denable-audit=true to run the lazy Sinebar audit matrix").step);
        return;
    }

    const sinebar_build = b.lazyImport(@This(), "sinebar") orelse return;
    const sinebar_dep = try b.dependencyLazy("sinebar", .{});
    const sinebar_mod = sinebar_dep.module("sinebar");

    sinebar_build.addAuditMatrix(b, audit_step, .{
        .name = "my-audit",
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .modes = &.{ .debug, .safe, .fast },
        .imports = &.{
            .{ .name = "sinebar", .module = sinebar_mod },
        },
        .profile = .smoke,
    });

    sinebar_build.addNoCommentsAudit(b, audit_step, .{
        .name = "my-no-comments",
        .paths = &.{ b.path("src"), b.path("build.zig") },
    });
}
```

Run it with `zig build audit -Denable-audit=true`. `b.lazyDependency` also works and returns null until Zig fetches the package.

### `addAuditMatrix`, `addContractAudit`, `addCAbiAudit` & `addNoCommentsAudit`

* **Imports:** Leave `.optimize` unset on modules in `.imports`, and `.target` too when `.cross_targets` is set, so each leg can choose its own. If a dependency pins either one, build it per leg with `.make_imports`.
* **Per-leg setup:** Attach C libraries or options with `.configure_module`. Keep `sinebar` in `.imports` or `.make_imports`.
* **Budgets:** `.profile` is `.smoke` or `.deep`. Read it in tests with `sinebar.activeAuditProfile().defaultIterationBudget()`, which returns 256 or 4096.
* **Order:** Optimized native legs wait for Debug. Use `.prerequisites` to run checks before every leg, and `.debug_gate` to share one gate between matrices.
* **`addFastTest`:** Builds one Debug test binary. Every entry in `.filters` must match a test.
* **`addContractAudit`:** Compiles `.freestanding_modules` for freestanding targets. For 32-bit, set `.freestanding_targets = &sinebar_build.default_32bit_freestanding_targets`.
* **`addAttestedContractAudit`:** Does the same and returns a module that proves it. Import it as `freestanding_attestation` and pass it to `sinebar.verifyAttestedContract`. A module that was not compiled gives `error.FreestandingNotAttested`.
* **`addCAbiAudit`:** Checks a static library's `.symbols` and shared-library linking. Prototype and struct layout checks against the C header run only when `.header` is non-null. List intentional extras in `.allowed_unlisted_exports` and functions whose signatures it cannot compare in `.unverified_signatures`. It rejects `.c_flags` that change type layouts, such as `-fshort-enums`.
* **`addNoCommentsAudit`:** Fails on any Zig comment in `.paths`. Permit some with `.allow = .{ .safety = true, .doc_comments = true, .zig_fmt = true }`.

## Running one scenario and replaying its file

Name a model check with `sinebar.scenario.shadowScenario` or `bfsScenario`, collect them in `pub const scenarios`, and build a runner with `addScenarioRunner`. This repository's scenarios are in [protocol_framing.zig](examples/protocol_framing.zig):

```bash
zig build scenario -- --list
zig build scenario -- --test http1/content-length/wraps --out /tmp/wraps.json
zig build scenario -- --replay /tmp/wraps.json
```

`--test` takes an exact name, and accepts `--seed` (shadow scenarios only) and `--shrink-budget`. Exit codes are `0` for no failure or a matching replay, `2` for bad arguments or an unreadable file, `3` for a counterexample, `4` for a replay that did not match, and `5` for a required site that was never reached. To get the code directly, run `zig build install-scenario` and call `zig-out/bin/sinebar-scenario`.

A replay must reproduce its JSON file byte for byte. In that file, `minimal` means the shrinker finished, not that no shorter trace exists. `not_minimal` means it hit a limit first.

## Reading and replaying a failure

`verifyHarness` prints the seed, failure signature, shrunk steps, and encoded trace to stderr for a `killed` or `inconclusive` verdict, unless `emit_report` is false. The JSON verdict holds the same data and can be replayed:

```zig
var diag: sinebar.DecodeDiagnostic = undefined;
const replay = sinebar.replayVerdictJsonWithDiag(Model, Sut, Action, allocator, json, .clean, .{}, &diag) catch |err| {
    if (err == error.ActionSchemaMismatch) std.debug.print("{f}\n", .{diag});
    return err;
};
try std.testing.expect(replay.reproduced);
```

`diag` is set only when decoding the trace itself fails.

* **Planted bugs must fail in a step.** Failing in `init` is `inconclusive` unless you set `planted_expect_startup_failure`.
* **Name the cause.** Two bugs can share a signature. Define `pub fn failureTriggerId(self: *const Sut) []const u8` to tell them apart, and set `ShrinkConfig.require_same_trigger` to stop shrinking from switching bugs.
* **Watch for fields that never vary.** The sensitivity audit tests the comparator, not your test inputs. Set `require_varying_fields` to make unexercised fields inconclusive.
* **Read child output.** `ChildRunResult` and `CrossBinaryResult` keep the last 4 KiB of the child's stderr.

## Injecting transport faults

`sinebar.layers` stacks faults over a packet transport for sans-I/O protocols such as QUIC. List the layers from the sender inward and give each one a config:

```zig
const layers = sinebar.layers;
const Net = layers.Stack(layers.PacketQueue(layers.Datagram(1500), 64), .{
    layers.Latency, layers.DropPackets, layers.Reorder(8), layers.Duplicate, layers.RecordTrace(1024),
});

var net = try Net.init(.{}, seed, .{
    .{ .seeded = .{ .fixed_ns = 20_000_000, .jitter_ns = 5_000_000 } },
    .{ .seeded = .{ .ppm = 10_000 } },
    .{ .seeded = .{ .ppm = 50_000, .max_after_packets = 3, .hold_ns = 10_000_000 } },
    .{ .seeded = .{ .ppm = 10_000, .max_copies = 1 } },
    .{},
});

_ = try net.submit(now_ns, client, server, try layers.Datagram(1500).fromSlice(bytes));
while (net.poll(now_ns)) |packet| deliver(packet.to, packet.payload.slice());
const wake_ns = net.nextDeadlineNs();
```

* **Decisions:** Each one depends only on the layer seed, packet ID, and copy number. Packet IDs must be unique if you call `send` instead of `submit`. If you call a layer's `Wrap` directly, number layers of the same kind with `occurrence`, from 0 at the innermost.
* **Backpressure:** A send that returns an error did not accept the packet. Poll, then retry.
* **Refused packets:** Check `net.stalledError()` when `nextDeadlineNs()` returns null. It reports a held packet or copy that the transport refused. The packet is kept and retried on each `send` and `poll`.
* **Reordering:** A held packet goes out after enough later packets pass it or when `hold_ns` expires. `hold_ns` must be above 0 when `ppm` is.
* **Scripts:** `net.trace().writeScript(&buffer)` saves the decisions and `Net.initScripted(.{}, script)` replays them. List `RecordTrace` last, or you get `error.TraceIncomplete`. A ring that overflowed gives `error.TraceTruncated`. For nested stacks, record in the inner one and give its script to both.
* **Shrinking:** Pass a script to `minimizeSchedule(layers.Decision, ...)`, and call `Net.initScripted(.{}, events)` in `run`.
* **Your own transport:** Provide `Message`, `SendError`, `send`, `poll`, `nextDeadlineNs`, and `note`. A send that returns an error must not keep the packet. If a refusal ends at a known time, include it in `nextDeadlineNs`. A wrapper must also declare `pub const layer_kinds = layers.layerKinds(Inner)`.

## Shrinking a failing fault schedule

When a simulation fails for a seed and a list of fault events, `minimizeSchedule` finds a short list that still fails the same way:

```zig
fn run(sim: *Sim, seed: u64, events: []const sinebar.FaultEvent) !?sinebar.FailureSignature {
    return sim.runFresh(seed, events);
}

var result = try sinebar.minimizeSchedule(sinebar.FaultEvent, allocator, seed, events, .{}, &sim, run);
defer result.deinit(allocator);
try result.writeReport(writer);
```

The report ends with a `const descriptor = "sinebar.schedule.v2:...";` line. Paste it into a test:

```zig
var replayed = try sinebar.replaySchedule(sinebar.FaultEvent, allocator, descriptor, &sim, run);
defer replayed.deinit(allocator);
try std.testing.expectEqual(.no_failure, replayed.verdict);
```

* `run` must start fresh and depend only on the seed and events. Otherwise you may get `error.NondeterministicRun`.
* `is_minimal` means that removing any single event makes the failure go away. It is false when `max_evaluations` ran out.
* Any serializable event type works. Declare `pub fn identity(self: Event) Key` to keep IDs fixed while amounts shrink.
* `reproduced` means every field of the failure signature matches.
* A damaged descriptor, or one for an event type with different fields, is rejected.

## Checking cumulative cost

Pass `.max_cost = limit` to `BfsModelChecker(Model, Action).check` to bound the total cost of any path. Each transition costs one unless you define `pub fn transitionCost(before: *const State, action: Action, after: *const State) u64`. Other signatures are ignored. Costs must be deterministic and equal for symmetric states.

A path over the limit returns `.cost_exceeded`, and a reachable cycle with positive cost returns `.positive_cost_cycle`. Safety and livelock failures come first. It takes O(V + E) storage and O(VE) time.

## Checking concurrent histories

`LinearizabilityChecker(Spec)` takes a sequential specification with `State`, `Input`, `Output`, and `pub fn step(state: *State, input: Input, output: Output) bool`. Apply the operation to `state` and return whether the output matches. Keep all mutable state in that value.

```zig
const Checker = sinebar.LinearizabilityChecker(Spec);
var scratch: [history.len]Checker.Frame = undefined;
const status = Checker.check(initial, &history, &scratch, 100_000);
```

Supply operations in call order, with one scratch frame each. An overlap group may hold 64 completed operations. The last argument limits step calls. On `.linearizable`, each frame's `chosen` gives the serial order, up to the first `history.len`. Only `.not_linearizable` disproves a history.

* **Lost replies:** Set `response = null` and define `pub fn stepIndeterminate(state: *State, input: Input) bool`. The call may take effect later or never. A history may hold 64.
* **Program order:** Set `client` to order one client's calls at equal timestamps. After a lost reply, use a new ID.

## Proofs, symmetry, liveness, and power loss

* **Proofs:** `assertProved` needs a complete search that hit every `required_sites` entry, a `fn (*const State, Action, ?*const State) bool` whose last argument is null for a refused action.
* **Symmetry:** An unsound `canonicalize` gives `.unsound_symmetry`. `assertProved` rejects searches where it or a `canonicalView` merged states.
* **Liveness:** `.violated` has a `prefix` and a repeating `cycle`, empty in a terminal state. `canonicalize` and `canonicalView` are not allowed.
* **Power loss:** `atomic_write_bytes` tears one unsynced write per crash state. A failed `fsync` loses its dirty pages even if a retry succeeds; `SimIo.syncs_until_eio` injects one. Rename and sync through one handle, not a nested path.

## License

MIT. See [LICENSE](LICENSE).
