const std = @import("std");
const shrink = @import("shrink.zig");
const trace = @import("trace.zig");

pub const schema = "sinebar.schedule.v2";
pub const max_events: usize = 4096;

const schema_family = "sinebar.schedule.v";
const schema_version = schema[schema_family.len..];
const checksum_seed: u64 = 0x517e_ba70_5c4e_d001;
const max_payload_shrink_steps: usize = 4096;

pub const FaultEvent = union(enum) {
    drop: struct { packet: u64 },
    reorder: struct { packet: u64, by: u32 },
    delay: struct { packet: u64, ns: u64 },
    choose: struct { step: u64, task: u32 },

    pub const Identity = struct {
        kind: std.meta.Tag(FaultEvent),
        id: u64,
        task: u32 = 0,
    };

    pub fn identity(self: FaultEvent) Identity {
        return switch (self) {
            .drop => |event| .{ .kind = .drop, .id = event.packet },
            .reorder => |event| .{ .kind = .reorder, .id = event.packet },
            .delay => |event| .{ .kind = .delay, .id = event.packet },
            .choose => |event| .{ .kind = .choose, .id = event.step, .task = event.task },
        };
    }
};

pub const Config = struct {
    max_evaluations: usize = 16_384,
    shrink_payloads: bool = true,
    require_same_trigger: bool = false,
    confirm_runs: u8 = 2,
};

pub const MinimizeError = error{
    OutOfMemory,
    ScheduleTooLong,
    ZeroEvalBudget,
    ZeroConfirmRuns,
    FailureNotReproduced,
    NondeterministicRun,
};

pub const DescriptorError = error{
    OutOfMemory,
    NotAScheduleDescriptor,
    UnsupportedDescriptorVersion,
    DescriptorDamaged,
    MalformedDescriptor,
    EventSchemaMismatch,
    ScheduleTooLong,
};

pub const Verdict = enum { reproduced, different_failure, no_failure };

fn RunError(comptime run: anytype) type {
    const Return = @typeInfo(@TypeOf(run)).@"fn".return_type orelse
        @compileError("schedule: run must have a concrete return type");
    return switch (@typeInfo(Return)) {
        .error_union => |info| info.error_set,
        else => error{},
    };
}

fn hasIdentity(comptime Event: type) bool {
    return switch (@typeInfo(Event)) {
        .@"struct", .@"union", .@"enum" => @hasDecl(Event, "identity"),
        else => false,
    };
}

pub fn Minimized(comptime Event: type) type {
    return struct {
        const Self = @This();

        seed: u64,
        events: []Event,
        original_len: usize,
        evaluations: usize,
        runs: usize,
        other_failures_rejected: usize,
        signature: shrink.FailureSignature,
        trigger_changed: bool,
        is_minimal: bool,
        descriptor: []u8,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.events);
            allocator.free(self.descriptor);
            self.signature.deinitOwned(allocator);
            self.* = undefined;
        }

        pub fn writeReport(self: *const Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("schedule failure: {f}\n", .{self.signature});
            try writer.print("shrunk {d} -> {d} events ({s}, {d} evaluations, {d} runs, {d} other failures rejected)\n", .{
                self.original_len,
                self.events.len,
                if (self.is_minimal) "minimal" else "not proven minimal",
                self.evaluations,
                self.runs,
                self.other_failures_rejected,
            });
            if (self.trigger_changed) try writer.writeAll("warning: the shrunk schedule has a different trigger\n");
            try writeSchedule(Event, writer, self.seed, self.events, self.descriptor);
        }
    };
}

pub fn Recorded(comptime Event: type) type {
    return struct {
        const Self = @This();

        seed: u64,
        signature: shrink.FailureSignature,
        events: []Event,
        descriptor: []u8,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.events);
            allocator.free(self.descriptor);
            self.signature.deinitOwned(allocator);
            self.* = undefined;
        }
    };
}

pub fn Replayed(comptime Event: type) type {
    return struct {
        const Self = @This();

        verdict: Verdict,
        recorded: Recorded(Event),
        signature: ?shrink.FailureSignature,

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            self.recorded.deinit(allocator);
            if (self.signature) |*signature| signature.deinitOwned(allocator);
            self.* = undefined;
        }

        pub fn writeReport(self: *const Self, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try writer.print("schedule replay: {s}\n", .{@tagName(self.verdict)});
            try writeFailure(writer, "recorded", self.recorded.signature);
            if (self.signature) |signature| try writeFailure(writer, "observed", signature);
            try writeSchedule(Event, writer, self.recorded.seed, self.recorded.events, self.recorded.descriptor);
        }
    };
}

fn writeFailure(writer: *std.Io.Writer, label: []const u8, signature: shrink.FailureSignature) std.Io.Writer.Error!void {
    try writer.print("{s} failure: {f}", .{ label, signature });
    if (signature.failure_kind == .missing_expected_error and signature.error_code.len > 0) {
        try writer.print(" error={q}", .{signature.error_code});
    }
    try writer.writeByte('\n');
}

fn writeSchedule(
    comptime Event: type,
    writer: *std.Io.Writer,
    seed: u64,
    events: []const Event,
    descriptor: []const u8,
) std.Io.Writer.Error!void {
    try writer.print("seed: 0x{x:0>16}\n", .{seed});
    for (events, 0..) |event, index| {
        try writer.print("  [{d}] ", .{index});
        try trace.writeJsonValue(Event, writer, event);
        try writer.writeByte('\n');
    }
    try writer.print("const descriptor = \"{s}\";\n", .{descriptor});
}

fn Probe(comptime Event: type, comptime Context: type, comptime run: anytype) type {
    return struct {
        const Self = @This();
        const Step = trace.TraceStep(Event);

        context: Context,
        seed: u64,
        original: []const Event,
        scratch: []Event,
        runs: usize = 0,
        run_error: ?anyerror = null,
        baseline: ?shrink.FailureSignature = null,

        fn call(self: *Self, events: []const Event) RunError(run)!?shrink.FailureSignature {
            self.runs += 1;
            return run(self.context, self.seed, events);
        }

        fn confirm(
            self: *Self,
            events: []const Event,
            expected: ?shrink.FailureSignature,
            times: usize,
        ) (RunError(run) || error{NondeterministicRun})!void {
            for (0..times) |_| {
                const observed = try self.call(events);
                const same = if (expected) |wanted|
                    if (observed) |signature| signature.eql(wanted) else false
                else
                    observed == null;
                if (!same) return error.NondeterministicRun;
            }
        }

        fn oracle(self: *Self, steps: []const Step) error{RunFailed}!?shrink.FailureSignature {
            const events = self.scratch[0..steps.len];
            for (steps, events) |step, *event| {
                if (comptime hasIdentity(Event)) {
                    const source = self.original[@intCast(step.fault_plan.mono_delta_ns)];
                    if (!std.meta.eql(source.identity(), step.action.identity())) return null;
                }
                event.* = step.action;
            }
            const observed = self.call(events) catch |err| return self.stop(err);
            if (self.baseline) |wanted| {
                self.baseline = null;
                const same = if (observed) |signature| signature.eql(wanted) else false;
                if (!same) return self.stop(error.NondeterministicRun);
            }
            return observed;
        }

        fn stop(self: *Self, err: anyerror) error{RunFailed} {
            self.run_error = err;
            return error.RunFailed;
        }
    };
}

pub fn minimize(
    comptime Event: type,
    allocator: std.mem.Allocator,
    seed: u64,
    events: []const Event,
    config: Config,
    context: anytype,
    comptime run: anytype,
) (MinimizeError || RunError(run))!Minimized(Event) {
    if (events.len > max_events) return error.ScheduleTooLong;
    if (config.max_evaluations == 0) return error.ZeroEvalBudget;
    if (config.confirm_runs == 0) return error.ZeroConfirmRuns;

    const scratch = try allocator.alloc(Event, events.len);
    defer allocator.free(scratch);
    const ScheduleProbe = Probe(Event, @TypeOf(context), run);
    var probe: ScheduleProbe = .{ .context = context, .seed = seed, .original = events, .scratch = scratch };

    const first = try probe.call(events);
    var recorded: ?shrink.FailureSignature = if (first) |signature| try signature.dupe(allocator) else null;
    defer if (recorded) |*signature| signature.deinitOwned(allocator);
    try probe.confirm(events, recorded, config.confirm_runs);
    const expected = recorded orelse return error.FailureNotReproduced;
    probe.baseline = expected;

    const steps = try allocator.alloc(ScheduleProbe.Step, events.len);
    defer allocator.free(steps);
    for (steps, events, 0..) |*step, event, index| {
        step.* = .withFault(event, .withClock(@intCast(index), 0));
    }

    var best = shrink.shrinkTrace(Event, allocator, steps, expected, .{
        .max_evals = config.max_evaluations,
        .shrink_fault_plans = false,
        .shrink_payloads = config.shrink_payloads,
        .max_array_shrink_elems = std.math.maxInt(usize),
        .max_scalar_shrink_steps = max_payload_shrink_steps,
        .require_same_trigger = config.require_same_trigger,
    }, &probe, ScheduleProbe.oracle) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FailureNotReproduced, error.SignatureMismatch => return error.NondeterministicRun,
        error.RunFailed => return @errorCast(probe.run_error.?),
        else => unreachable,
    };
    defer best.deinit(allocator);

    const minimal = try allocator.alloc(Event, best.steps.len);
    errdefer allocator.free(minimal);
    for (minimal, best.steps) |*event, step| event.* = step.action;
    try probe.confirm(minimal, best.signature, config.confirm_runs);

    const descriptor = try encodeDescriptor(Event, allocator, seed, best.signature, minimal);
    const signature = best.signature;
    best.signature = .{ .failure_kind = signature.failure_kind };
    return .{
        .seed = seed,
        .events = minimal,
        .original_len = events.len,
        .evaluations = best.evaluations,
        .runs = probe.runs,
        .other_failures_rejected = best.rejected_other_signature,
        .signature = signature,
        .trigger_changed = best.trigger_changed,
        .is_minimal = best.isMinimal(),
        .descriptor = descriptor,
    };
}

fn checksum(sealed: []const u8) [16]u8 {
    var out: [16]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{x:0>16}", .{std.hash.Wyhash.hash(checksum_seed, sealed)}) catch unreachable;
    return out;
}

fn writeSignature(writer: *std.Io.Writer, signature: shrink.FailureSignature) std.Io.Writer.Error!void {
    try writer.writeByte(@backingInt(signature.failure_kind));
    try writer.writeByte(@backingInt(signature.origin));
    try writer.writeByte(@intFromBool(signature.oom_injected));
    try writer.writeByte(@intFromBool(signature.exit_code != null));
    if (signature.exit_code) |code| try writer.writeInt(u32, code, .little);
    for ([_][]const u8{
        signature.failed_invariant_id,
        signature.error_code,
        signature.expected_error_code,
        signature.trigger_id,
    }) |text| {
        try writer.writeInt(u64, text.len, .little);
        try writer.writeAll(text);
    }
}

fn readSignature(reader: *std.Io.Reader) error{ ReadFailed, EndOfStream, InvalidSignature }!shrink.FailureSignature {
    var signature: shrink.FailureSignature = .{
        .failure_kind = std.enums.fromInt(shrink.FailureKind, try reader.takeByte()) orelse return error.InvalidSignature,
        .origin = std.enums.fromInt(shrink.FailureOrigin, try reader.takeByte()) orelse return error.InvalidSignature,
        .oom_injected = try readFlag(reader),
    };
    if (try readFlag(reader)) signature.exit_code = try reader.takeInt(u32, .little);
    for ([_]*[]const u8{
        &signature.failed_invariant_id,
        &signature.error_code,
        &signature.expected_error_code,
        &signature.trigger_id,
    }) |text| {
        const len = try reader.takeInt(u64, .little);
        if (len > reader.bufferedLen()) return error.InvalidSignature;
        text.* = try reader.take(@intCast(len));
    }
    if (reader.bufferedLen() != 0) return error.InvalidSignature;
    return signature;
}

fn readFlag(reader: *std.Io.Reader) error{ ReadFailed, EndOfStream, InvalidSignature }!bool {
    return switch (try reader.takeByte()) {
        0 => false,
        1 => true,
        else => error.InvalidSignature,
    };
}

pub fn encodeDescriptor(
    comptime Event: type,
    allocator: std.mem.Allocator,
    seed: u64,
    signature: shrink.FailureSignature,
    events: []const Event,
) error{ OutOfMemory, ScheduleTooLong }![]u8 {
    if (events.len > max_events) return error.ScheduleTooLong;
    const steps = try allocator.alloc(trace.TraceStep(Event), events.len);
    defer allocator.free(steps);
    for (steps, events) |*step, event| step.* = .init(event);

    var identity: std.Io.Writer.Allocating = .init(allocator);
    defer identity.deinit();
    writeSignature(&identity.writer, signature) catch return error.OutOfMemory;

    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    out.writer.print("{s}:{x:0>16}:{b64}:", .{ schema, seed, identity.written() }) catch return error.OutOfMemory;
    trace.writeTraceBase64(Event, &out.writer, steps) catch |err| switch (err) {
        error.WriteFailed, error.OutOfMemory => return error.OutOfMemory,
        else => unreachable,
    };
    out.writer.writeByte(':') catch return error.OutOfMemory;
    const sum = checksum(out.written());
    out.writer.writeAll(&sum) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

pub fn parseDescriptor(
    comptime Event: type,
    allocator: std.mem.Allocator,
    text: []const u8,
) DescriptorError!Recorded(Event) {
    if (!std.mem.startsWith(u8, text, schema_family)) return error.NotAScheduleDescriptor;
    const version_end = std.mem.indexOfScalarPos(u8, text, schema_family.len, ':') orelse return error.DescriptorDamaged;
    if (!std.mem.eql(u8, text[schema_family.len..version_end], schema_version)) return error.UnsupportedDescriptorVersion;
    const body_start = version_end + 1;
    const body_end = std.mem.lastIndexOfScalar(u8, text, ':').?;
    if (!std.mem.eql(u8, text[body_end + 1 ..], &checksum(text[0 .. body_end + 1]))) return error.DescriptorDamaged;
    if (body_end < body_start) return error.MalformedDescriptor;

    var fields = std.mem.splitScalar(u8, text[body_start..body_end], ':');
    const seed = try parseHex(fields.first());
    var signature = try decodeSignature(allocator, fields.next() orelse return error.MalformedDescriptor);
    errdefer signature.deinitOwned(allocator);
    const events = try decodeEvents(Event, allocator, fields.rest());
    errdefer allocator.free(events);

    const canonical = try encodeDescriptor(Event, allocator, seed, signature, events);
    errdefer allocator.free(canonical);
    if (!std.mem.eql(u8, canonical, text)) return error.MalformedDescriptor;
    return .{ .seed = seed, .signature = signature, .events = events, .descriptor = canonical };
}

fn parseHex(text: []const u8) error{MalformedDescriptor}!u64 {
    return std.fmt.parseInt(u64, text, 16) catch error.MalformedDescriptor;
}

fn decodeBase64(allocator: std.mem.Allocator, text: []const u8) error{ OutOfMemory, MalformedDescriptor }![]u8 {
    const decoder = std.base64.standard.Decoder;
    const bytes = try allocator.alloc(u8, decoder.calcSizeForSlice(text) catch return error.MalformedDescriptor);
    errdefer allocator.free(bytes);
    decoder.decode(bytes, text) catch return error.MalformedDescriptor;
    return bytes;
}

fn decodeSignature(allocator: std.mem.Allocator, text: []const u8) error{ OutOfMemory, MalformedDescriptor }!shrink.FailureSignature {
    const bytes = try decodeBase64(allocator, text);
    defer allocator.free(bytes);
    var reader: std.Io.Reader = .fixed(bytes);
    const borrowed = readSignature(&reader) catch return error.MalformedDescriptor;
    return borrowed.dupe(allocator);
}

fn decodeEvents(comptime Event: type, allocator: std.mem.Allocator, text: []const u8) DescriptorError![]Event {
    const bytes = try decodeBase64(allocator, text);
    defer allocator.free(bytes);

    const budget = max_events *| @sizeOf(trace.TraceStep(Event));
    const steps = trace.decodeTraceWithBudget(Event, allocator, bytes, budget, null) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ActionSchemaMismatch => error.EventSchemaMismatch,
        error.DecodeBudgetExceeded => error.ScheduleTooLong,
        else => error.MalformedDescriptor,
    };
    defer allocator.free(steps);
    const events = try allocator.alloc(Event, steps.len);
    for (events, steps) |*event, step| event.* = step.action;
    return events;
}

pub fn replay(
    comptime Event: type,
    allocator: std.mem.Allocator,
    descriptor: []const u8,
    context: anytype,
    comptime run: anytype,
) (DescriptorError || RunError(run))!Replayed(Event) {
    var recorded = try parseDescriptor(Event, allocator, descriptor);
    errdefer recorded.deinit(allocator);
    const outcome: RunError(run)!?shrink.FailureSignature = run(context, recorded.seed, recorded.events);
    const observed = try outcome;
    const signature: ?shrink.FailureSignature = if (observed) |found| try found.dupe(allocator) else null;
    const verdict: Verdict = if (signature) |found|
        if (found.eql(recorded.signature)) .reproduced else .different_failure
    else
        .no_failure;
    return .{ .verdict = verdict, .recorded = recorded, .signature = signature };
}

const testing = std.testing;

const LeaseRace = struct {
    const renewal_packet: u64 = 71;
    const revoke_packet: u64 = 88;
    const rival_task: u32 = 9;
    const lease_ns: u64 = 1_000;
    const schedule_len = 64;
    const split_brain: shrink.FailureSignature = .{
        .failure_kind = .invariant_violation,
        .origin = .sut,
        .failed_invariant_id = "single_lease_owner",
    };

    seed: u64,
    fixed: bool = false,

    fn run(self: LeaseRace, seed: u64, events: []const FaultEvent) ?shrink.FailureSignature {
        if (seed != self.seed) return .{ .failure_kind = .custom, .error_code = "seed_changed" };
        var renewal_late = false;
        var rival_owns = false;
        for (events) |event| switch (event) {
            .delay => |delay| {
                if (delay.packet == renewal_packet and delay.ns >= lease_ns) renewal_late = true;
            },
            .choose => |choice| {
                if (choice.task == rival_task and renewal_late) rival_owns = true;
            },
            .drop => |drop| {
                if (drop.packet == revoke_packet and rival_owns and !self.fixed) return split_brain;
            },
            .reorder => {},
        };
        return null;
    }

    fn planted(seed: u64) [3]FaultEvent {
        return .{
            .{ .delay = .{ .packet = renewal_packet, .ns = lease_ns + 17 + seed * 1_000 } },
            .{ .choose = .{ .step = 500 + seed, .task = rival_task } },
            .{ .drop = .{ .packet = revoke_packet } },
        };
    }

    fn schedule(seed: u64) [schedule_len]FaultEvent {
        var prng = std.Random.DefaultPrng.init(seed);
        const random = prng.random();
        var events: [schedule_len]FaultEvent = undefined;
        for (&events) |*event| {
            const id: u64 = 1_000 + random.uintLessThan(u32, 1_000);
            const amount = random.uintLessThan(u32, 100_000);
            event.* = switch (random.uintLessThan(u8, 4)) {
                0 => .{ .drop = .{ .packet = id } },
                1 => .{ .reorder = .{ .packet = id, .by = amount % 8 } },
                2 => .{ .delay = .{ .packet = id, .ns = amount } },
                else => .{ .choose = .{ .step = id, .task = amount % rival_task } },
            };
        }
        events[0] = .{ .drop = .{ .packet = revoke_packet } };
        events[1] = .{ .choose = .{ .step = 400, .task = rival_task } };
        var position: u32 = 2;
        for (planted(seed), 0..) |event, index| {
            const last = schedule_len - 3 + @as(u32, @intCast(index));
            position += random.uintLessThan(u32, last - position + 1);
            events[position] = event;
            position += 1;
        }
        return events;
    }
};

const golden_seed: u64 = 1;
const golden_descriptor = "sinebar.schedule.v2:0000000000000001:AAIAABIAAAAAAAAAc2luZ2xlX2xlYXNlX293bmVyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:U0JUUgEANbFdCVsaq7sDAAAAMgAAAAAAAAAAAAAAAAAAAAAAAAD//wAA/////wAA//8AAAAAAgBHAAAAAAAAAOgDAAAAAAAALgAAAAAAAAAAAAAAAAAAAAAAAAD//wAA/////wAA//8AAAAAAwD1AQAAAAAAAAkAAAAqAAAAAAAAAAAAAAAAAAAAAAAAAP//AAD/////AAD//wAAAAAAAFgAAAAAAAAA:0473c2a7b900dfad";

fn expectOneMinimal(model: LeaseRace, events: []const FaultEvent) !void {
    for (0..events.len) |skip| {
        var buf: [LeaseRace.schedule_len]FaultEvent = undefined;
        @memcpy(buf[0..skip], events[0..skip]);
        @memcpy(buf[skip .. events.len - 1], events[skip + 1 ..]);
        try testing.expectEqual(null, model.run(model.seed, buf[0 .. events.len - 1]));
    }
}

test "schedule: an order-dependent three-event race hidden in 64 random events shrinks to those three" {
    for ([_]u64{ golden_seed, 2, 3, 5, 8, 13 }) |seed| {
        const model: LeaseRace = .{ .seed = seed };
        const events = LeaseRace.schedule(seed);
        var want = LeaseRace.planted(seed);

        var kept = try minimize(FaultEvent, testing.allocator, seed, &events, .{ .shrink_payloads = false }, model, LeaseRace.run);
        defer kept.deinit(testing.allocator);
        try testing.expectEqualSlices(FaultEvent, &want, kept.events);

        var result = try minimize(FaultEvent, testing.allocator, seed, &events, .{}, model, LeaseRace.run);
        defer result.deinit(testing.allocator);
        want[0].delay.ns = LeaseRace.lease_ns;
        try testing.expectEqualSlices(FaultEvent, &want, result.events);
        try testing.expect(result.is_minimal);
        try testing.expectEqual(events.len, result.original_len);
        try testing.expect(result.signature.eql(LeaseRace.split_brain));
        try expectOneMinimal(model, result.events);

        var swapped = want;
        std.mem.swap(FaultEvent, &swapped[1], &swapped[2]);
        try testing.expectEqual(null, model.run(seed, &swapped));
        swapped = want;
        std.mem.swap(FaultEvent, &swapped[0], &swapped[1]);
        try testing.expectEqual(null, model.run(seed, &swapped));

        var again = try minimize(FaultEvent, testing.allocator, seed, &events, .{}, model, LeaseRace.run);
        defer again.deinit(testing.allocator);
        try testing.expectEqualStrings(result.descriptor, again.descriptor);
        if (seed == golden_seed) try testing.expectEqualStrings(golden_descriptor, result.descriptor);
    }
}

test "schedule: a budget-limited result still fails and is never called minimal" {
    const model: LeaseRace = .{ .seed = 3 };
    const events = LeaseRace.schedule(3);
    var full = try minimize(FaultEvent, testing.allocator, 3, &events, .{}, model, LeaseRace.run);
    defer full.deinit(testing.allocator);
    for ([_]usize{ 1, 2, 10, full.evaluations - 1 }) |budget| {
        var result = try minimize(FaultEvent, testing.allocator, 3, &events, .{ .max_evaluations = budget }, model, LeaseRace.run);
        defer result.deinit(testing.allocator);
        try testing.expect(!result.is_minimal);
        try testing.expectEqual(budget, result.evaluations);
        try testing.expect(model.run(3, result.events).?.eql(LeaseRace.split_brain));
    }
    try testing.expectError(error.ZeroEvalBudget, minimize(FaultEvent, testing.allocator, 3, &events, .{ .max_evaluations = 0 }, model, LeaseRace.run));
}

test "schedule: shrinking never slips to a different failure" {
    const Model = struct {
        const wanted: shrink.FailureSignature = .{ .failure_kind = .custom, .error_code = "stale_read" };
        const other: shrink.FailureSignature = .{ .failure_kind = .custom, .error_code = "torn_write" };

        fn run(_: void, _: u64, events: []const u8) ?shrink.FailureSignature {
            var armed = false;
            for (events) |event| switch (event) {
                1 => armed = true,
                2 => return if (armed) wanted else other,
                else => {},
            };
            return null;
        }
    };
    var result = try minimize(u8, testing.allocator, 0, &.{ 7, 1, 9, 2, 4 }, .{}, {}, Model.run);
    defer result.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, &.{ 1, 2 }, result.events);
    try testing.expect(result.signature.eql(Model.wanted));
    try testing.expect(result.other_failures_rejected > 0);
    try testing.expect(result.is_minimal);
}

test "schedule: amounts shrink while event identities stay fixed" {
    const Model = struct {
        fn run(_: void, _: u64, events: []const FaultEvent) ?shrink.FailureSignature {
            for (events) |event| switch (event) {
                .delay => |delay| if (delay.packet >= 5 and delay.ns >= 40) return .{ .failure_kind = .timeout },
                else => {},
            };
            return null;
        }
        fn runPlain(_: void, _: u64, events: []const [2]u64) ?shrink.FailureSignature {
            for (events) |event| {
                if (event[0] >= 5 and event[1] >= 40) return .{ .failure_kind = .timeout };
            }
            return null;
        }
    };
    const events = [_]FaultEvent{
        .{ .drop = .{ .packet = 6 } },
        .{ .delay = .{ .packet = 900, .ns = std.math.maxInt(u64) } },
    };
    var keyed = try minimize(FaultEvent, testing.allocator, 0, &events, .{}, {}, Model.run);
    defer keyed.deinit(testing.allocator);
    try testing.expectEqualSlices(FaultEvent, &.{.{ .delay = .{ .packet = 900, .ns = 40 } }}, keyed.events);
    try testing.expect(keyed.is_minimal);
    try testing.expect(keyed.runs < keyed.evaluations);

    var plain = try minimize([2]u64, testing.allocator, 0, &.{ .{ 6, 0 }, .{ 900, 77 } }, .{}, {}, Model.runPlain);
    defer plain.deinit(testing.allocator);
    try testing.expectEqualSlices([2]u64, &.{.{ 5, 40 }}, plain.events);
}

test "schedule: a nondeterministic run is refused on the original and on the final schedule" {
    const Flaky = struct {
        const steady: shrink.FailureSignature = .{ .failure_kind = .crash };

        mode: enum { stops_failing, changes_failure, starts_failing, late_trigger, only_final },
        calls: usize = 0,
        single_calls: usize = 0,

        fn run(self: *@This(), _: u64, events: []const u8) ?shrink.FailureSignature {
            self.calls += 1;
            if (self.mode == .only_final) {
                if (events.len == 0) return null;
                if (events.len > 1) return steady;
                self.single_calls += 1;
                return if (self.single_calls == 1) steady else null;
            }
            return switch (self.mode) {
                .stops_failing => if (self.calls == 1) steady else null,
                .starts_failing => if (self.calls == 1) null else steady,
                .changes_failure => if (self.calls == 1) steady else .{ .failure_kind = .timeout },
                .late_trigger => if (self.calls <= 3) steady else .{ .failure_kind = .crash, .trigger_id = "later" },
                .only_final => unreachable,
            };
        }
    };
    inline for (.{ .only_final, .late_trigger, .stops_failing, .changes_failure, .starts_failing }) |mode| {
        var flaky: Flaky = .{ .mode = mode };
        try testing.expectError(error.NondeterministicRun, minimize(u8, testing.allocator, 0, &.{ 1, 2, 3 }, .{ .require_same_trigger = true }, &flaky, Flaky.run));
        try testing.expectEqual(mode == .only_final or mode == .late_trigger, flaky.calls > 2);
    }
}

test "schedule: a passing schedule and an error from run are reported as themselves" {
    const Fallible = struct {
        fn run(fail_below: usize, _: u64, events: []const u8) error{SimulatorBroke}!?shrink.FailureSignature {
            if (events.len < fail_below) return error.SimulatorBroke;
            return if (events.len > 0) .{ .failure_kind = .crash } else null;
        }
    };
    try testing.expectError(error.FailureNotReproduced, minimize(u8, testing.allocator, 0, &.{}, .{}, @as(usize, 0), Fallible.run));
    try testing.expectError(error.SimulatorBroke, minimize(u8, testing.allocator, 0, &.{ 1, 2 }, .{}, @as(usize, 2), Fallible.run));
    var result = try minimize(u8, testing.allocator, 0, &.{ 1, 2 }, .{}, @as(usize, 0), Fallible.run);
    defer result.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, &.{0}, result.events);
}

test "schedule: descriptor rejects truncation, edits, other versions and other event types" {
    var parsed = try parseDescriptor(FaultEvent, testing.allocator, golden_descriptor);
    defer parsed.deinit(testing.allocator);
    const rewritten = try encodeDescriptor(FaultEvent, testing.allocator, parsed.seed, parsed.signature, parsed.events);
    defer testing.allocator.free(rewritten);
    try testing.expectEqualStrings(golden_descriptor, rewritten);
    for (golden_descriptor) |char| try testing.expect(char > ' ' and char < 0x7f and char != '"' and char != '\\');

    for (0..golden_descriptor.len) |len| {
        const want = if (len < schema_family.len) error.NotAScheduleDescriptor else error.DescriptorDamaged;
        try testing.expectError(want, parseDescriptor(FaultEvent, testing.allocator, golden_descriptor[0..len]));
    }
    var edited = golden_descriptor.*;
    for (&edited, 0..) |*char, index| {
        const saved = char.*;
        defer char.* = saved;
        char.* = if (saved == 'A') 'B' else 'A';
        const want = if (index < schema_family.len)
            error.NotAScheduleDescriptor
        else if (index <= schema.len)
            error.UnsupportedDescriptorVersion
        else
            error.DescriptorDamaged;
        try testing.expectError(want, parseDescriptor(FaultEvent, testing.allocator, &edited));
    }
    try testing.expectError(error.DescriptorDamaged, parseDescriptor(FaultEvent, testing.allocator, golden_descriptor ++ "\n"));
    try testing.expectError(error.EventSchemaMismatch, parseDescriptor(u8, testing.allocator, golden_descriptor));
    try testing.expectError(error.UnsupportedDescriptorVersion, parseDescriptor(FaultEvent, testing.allocator, "sinebar.schedule.v1:0"));
}

fn reseal(text: []u8) void {
    const sum = checksum(text[0 .. text.len - 16]);
    @memcpy(text[text.len - 16 ..], &sum);
}

test "schedule: hostile descriptors with a valid checksum are canonical or rejected" {
    var text = golden_descriptor.*;
    var rejected: usize = 0;
    for (schema.len + 1..text.len - 17) |index| {
        const saved = text[index];
        defer text[index] = saved;
        for ("0Af/=:+_ \x00\xff") |replacement| {
            text[index] = replacement;
            reseal(&text);
            if (parseDescriptor(FaultEvent, testing.allocator, &text)) |accepted| {
                var parsed = accepted;
                defer parsed.deinit(testing.allocator);
                try testing.expectEqualStrings(&text, parsed.descriptor);
            } else |_| rejected += 1;
        }
    }
    try testing.expect(rejected > 0);

    const headless = schema ++ ":" ++ comptime checksum(schema ++ ":");
    try testing.expectError(error.MalformedDescriptor, parseDescriptor(FaultEvent, testing.allocator, headless));

    const long = try testing.allocator.alloc(trace.TraceStep(void), max_events + 1);
    defer testing.allocator.free(long);
    @memset(long, .init({}));
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var identity: std.Io.Writer.Allocating = .init(testing.allocator);
    defer identity.deinit();
    try writeSignature(&identity.writer, LeaseRace.split_brain);
    try out.writer.print("{s}:{x:0>16}:{b64}:", .{ schema, 0, identity.written() });
    try trace.writeTraceBase64(void, &out.writer, long);
    try out.writer.print(":{x:0>16}", .{0});
    reseal(out.written());
    try testing.expectError(error.ScheduleTooLong, parseDescriptor(void, testing.allocator, out.written()));
}

test "schedule: replay reports reproduced, different failure and no failure" {
    const Broken = struct {
        fn run(_: void, _: u64, _: []const FaultEvent) error{SimulatorBroke}!?shrink.FailureSignature {
            return .{ .failure_kind = .crash, .error_code = "segfault" };
        }
    };
    const model: LeaseRace = .{ .seed = golden_seed };
    var same = try replay(FaultEvent, testing.allocator, golden_descriptor, model, LeaseRace.run);
    defer same.deinit(testing.allocator);
    try testing.expectEqual(.reproduced, same.verdict);
    try testing.expectEqual(golden_seed, same.recorded.seed);

    var fixed = try replay(FaultEvent, testing.allocator, golden_descriptor, LeaseRace{ .seed = golden_seed, .fixed = true }, LeaseRace.run);
    defer fixed.deinit(testing.allocator);
    try testing.expectEqual(.no_failure, fixed.verdict);

    var other = try replay(FaultEvent, testing.allocator, golden_descriptor, {}, Broken.run);
    defer other.deinit(testing.allocator);
    try testing.expectEqual(.different_failure, other.verdict);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try other.writeReport(&out.writer);
    try testing.expect(std.mem.indexOf(u8, out.written(), "schedule replay: different_failure\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.written(), "error=\"segfault\"") != null);
}

test "schedule: replay tells apart two failures whose 64-bit hashes collide" {
    const Colliding = struct {
        const block = "same\xdb\x28\xb4\xa0\xd1\x7e\x03\xe7";
        const recorded: shrink.FailureSignature = .{ .failure_kind = .invariant_violation, .failed_invariant_id = block ++ "AAAAAAAA" };
        const observed: shrink.FailureSignature = .{ .failure_kind = .invariant_violation, .failed_invariant_id = block ++ "BBBBBBBB" };

        fn run(signature: shrink.FailureSignature, _: u64, _: []const u8) ?shrink.FailureSignature {
            return signature;
        }
    };
    try testing.expectEqual(Colliding.recorded.hash64(), Colliding.observed.hash64());
    var result = try minimize(u8, testing.allocator, 0, &.{1}, .{}, Colliding.recorded, Colliding.run);
    defer result.deinit(testing.allocator);
    var same = try replay(u8, testing.allocator, result.descriptor, Colliding.recorded, Colliding.run);
    defer same.deinit(testing.allocator);
    try testing.expectEqual(.reproduced, same.verdict);
    var other = try replay(u8, testing.allocator, result.descriptor, Colliding.observed, Colliding.run);
    defer other.deinit(testing.allocator);
    try testing.expectEqual(.different_failure, other.verdict);
}

test "schedule: a replay report shows a difference in any signature field" {
    const Model = struct {
        fn run(error_code: []const u8, _: u64, _: []const u8) ?shrink.FailureSignature {
            return .{ .failure_kind = .missing_expected_error, .error_code = error_code, .expected_error_code = "Timeout" };
        }
    };
    for ([_][2][]const u8{ .{ "Closed", "Reset" }, .{ "\xff", "\xfe" } }) |codes| {
        const descriptor = try encodeDescriptor(u8, testing.allocator, 0, Model.run(codes[0], 0, &.{}).?, &.{1});
        defer testing.allocator.free(descriptor);
        var replayed = try replay(u8, testing.allocator, descriptor, codes[1], Model.run);
        defer replayed.deinit(testing.allocator);
        try testing.expectEqual(.different_failure, replayed.verdict);
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try replayed.writeReport(&out.writer);
        var lines = std.mem.splitScalar(u8, out.written(), '\n');
        _ = lines.first();
        const recorded = lines.next().?["recorded".len..];
        const observed = lines.next().?["observed".len..];
        try testing.expect(std.mem.startsWith(u8, recorded, " failure: kind=missing_expected_error"));
        try testing.expect(std.mem.startsWith(u8, observed, " failure: kind=missing_expected_error"));
        try testing.expect(!std.mem.eql(u8, recorded, observed));
    }
}

test "schedule: a descriptor keeps every field of the failure signature" {
    const signatures = [_]shrink.FailureSignature{
        .{ .failure_kind = .invariant_violation },
        .{ .failure_kind = .custom, .origin = .runner, .oom_injected = true, .exit_code = 0 },
        .{
            .failure_kind = .missing_expected_error,
            .origin = .model,
            .failed_invariant_id = "a:b\n\"",
            .error_code = "ab",
            .expected_error_code = "\x00\xff",
            .exit_code = std.math.maxInt(u32),
            .trigger_id = "step 7",
        },
        .{ .failure_kind = .missing_expected_error, .origin = .model, .failed_invariant_id = "a:b\n\"a", .error_code = "b" },
    };
    for (signatures) |signature| {
        const descriptor = try encodeDescriptor(u8, testing.allocator, 9, signature, &.{ 1, 2 });
        defer testing.allocator.free(descriptor);
        var parsed = try parseDescriptor(u8, testing.allocator, descriptor);
        defer parsed.deinit(testing.allocator);
        try testing.expect(parsed.signature.eql(signature));
        try testing.expectEqualSlices(u8, &.{ 1, 2 }, parsed.events);
    }
}

test "schedule: the report prints the seed, every event and a pasteable descriptor" {
    const model: LeaseRace = .{ .seed = golden_seed };
    const events = LeaseRace.schedule(golden_seed);
    var result = try minimize(FaultEvent, testing.allocator, golden_seed, &events, .{}, model, LeaseRace.run);
    defer result.deinit(testing.allocator);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try result.writeReport(&out.writer);
    const tail = "seed: 0x0000000000000001\n" ++
        "  [0] {\"delay\":{\"packet\":\"71\",\"ns\":\"1000\"}}\n" ++
        "  [1] {\"choose\":{\"step\":\"501\",\"task\":9}}\n" ++
        "  [2] {\"drop\":{\"packet\":\"88\"}}\n" ++
        "const descriptor = \"" ++ golden_descriptor ++ "\";\n";
    try testing.expect(std.mem.endsWith(u8, out.written(), tail));
    try testing.expect(std.mem.indexOf(u8, out.written(), "shrunk 64 -> 3 events (minimal, ") != null);
}

fn minimizeAndReplay(allocator: std.mem.Allocator, events: []const FaultEvent) !void {
    const model: LeaseRace = .{ .seed = 2 };
    var result = try minimize(FaultEvent, allocator, 2, events, .{}, model, LeaseRace.run);
    defer result.deinit(allocator);
    var replayed = try replay(FaultEvent, allocator, result.descriptor, model, LeaseRace.run);
    defer replayed.deinit(allocator);
    try testing.expectEqual(.reproduced, replayed.verdict);
}

test "schedule: every allocation failure is reported without leaks" {
    const events = LeaseRace.schedule(2);
    try testing.checkAllAllocationFailures(testing.allocator, minimizeAndReplay, .{@as([]const FaultEvent, &events)});
}
