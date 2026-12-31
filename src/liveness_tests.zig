const std = @import("std");
const bfs = @import("bfs.zig");
const liveness = @import("liveness.zig");

const testing = std.testing;
const Status = liveness.Status;

const LinkAction = enum { send, drop, deliver, tick };

const LinkState = struct {
    phase: enum { idle, sent, delivered } = .idle,
    ticks: u1 = 0,

    fn isSent(self: *const LinkState) bool {
        return self.phase == .sent;
    }

    fn isDelivered(self: *const LinkState) bool {
        return self.phase == .delivered;
    }

    fn isUnreachable(_: *const LinkState) bool {
        return false;
    }
};

fn Link(comptime planted_ack_loss: bool) type {
    return struct {
        pub const State = LinkState;

        pub fn init() State {
            return .{};
        }

        pub fn actions(_: *const State, out: []LinkAction) []const LinkAction {
            const all = std.enums.values(LinkAction);
            @memcpy(out[0..all.len], all);
            return out[0..all.len];
        }

        pub fn step(state: *State, action: LinkAction) bool {
            switch (action) {
                .send => {
                    if (state.phase != .idle) return false;
                    state.phase = .sent;
                },
                .drop => {
                    if (state.phase != .sent) return false;
                    state.phase = .idle;
                },
                .deliver => {
                    if (state.phase != .sent) return false;
                    state.phase = if (planted_ack_loss) .idle else .delivered;
                },
                .tick => state.ticks +%= 1,
            }
            return true;
        }
    };
}

const Checker = liveness.LivenessChecker(Link(false), LinkAction);
const Buggy = liveness.LivenessChecker(Link(true), LinkAction);

fn only(comptime wanted: LinkAction) fn (LinkAction) bool {
    return struct {
        fn matches(action: LinkAction) bool {
            return action == wanted;
        }
    }.matches;
}

fn fair(comptime wanted: LinkAction, strength: liveness.Strength) Checker.Constraint {
    return .{ .name = @tagName(wanted), .strength = strength, .matches = only(wanted) };
}

const delivery: Checker.Claim = .{ .eventually = LinkState.isDelivered };
const strongly_fair = [_]Checker.Constraint{ fair(.send, .weak), fair(.deliver, .strong) };

fn expectLasso(
    comptime Model: type,
    comptime Action: type,
    lasso: liveness.LivenessChecker(Model, Action).Lasso,
    comptime target: fn (*const Model.State) bool,
) !void {
    const entry = bfs.replayTrace(Model, Action, lasso.prefix, .{});
    try testing.expectEqual(bfs.BfsStatus.completed, entry.status);
    var state = entry.final_state;
    try testing.expect(!target(&state));
    for (lasso.cycle, 0..) |_, i| {
        const replay = bfs.replayTrace(Model, Action, lasso.cycle[0 .. i + 1], .{ .initial_state = entry.final_state });
        try testing.expectEqual(bfs.BfsStatus.completed, replay.status);
        state = replay.final_state;
        try testing.expect(!target(&state));
    }
    try testing.expectEqual(entry.final_state, state);
}

test "liveness: eventually needs strong fairness when a competing drop keeps disabling delivery" {
    const Case = struct { fairness: []const Checker.Constraint, status: Status };
    for ([_]Case{
        .{ .fairness = &.{}, .status = .violated },
        .{ .fairness = &.{ fair(.send, .weak), fair(.deliver, .weak) }, .status = .violated },
        .{ .fairness = &.{fair(.deliver, .strong)}, .status = .violated },
        .{ .fairness = &strongly_fair, .status = .holds },
    }) |case| {
        var result = try Checker.check(testing.allocator, .{ .fairness = case.fairness }, delivery);
        defer result.deinit(testing.allocator);
        try testing.expectEqual(case.status, result.status);
        if (case.status == .holds) {
            try result.assertProved();
            try testing.expect(result.lasso == null);
        } else {
            try testing.expectError(error.LivenessViolated, result.assertProved());
            try testing.expect(result.lasso.?.cycle.len > 0);
            try expectLasso(Link(false), LinkAction, result.lasso.?, LinkState.isDelivered);
        }
    }
}

test "liveness: the reported cycle honours every fairness constraint" {
    var result = try Checker.check(testing.allocator, .{
        .fairness = &.{ fair(.send, .strong), fair(.deliver, .weak), fair(.tick, .weak) },
    }, delivery);
    defer result.deinit(testing.allocator);
    try testing.expectEqual(Status.violated, result.status);
    var seen: std.enums.EnumSet(LinkAction) = .empty;
    for (result.lasso.?.cycle) |step| seen.insert(step.action);
    try testing.expect(seen.contains(.send) and seen.contains(.drop) and seen.contains(.tick));
    try testing.expect(!seen.contains(.deliver));
    try expectLasso(Link(false), LinkAction, result.lasso.?, LinkState.isDelivered);

    var buffer: [512]u8 = undefined;
    const text = try std.fmt.bufPrint(&buffer, "{f}", .{result});
    try testing.expect(std.mem.startsWith(u8, text, "liveness status=violated prefix=["));
}

test "liveness planted bug: a lost acknowledgement breaks every temporal claim under full fairness" {
    const claims = [_]Checker.Claim{
        delivery,
        .{ .always_eventually = LinkState.isDelivered },
        .{ .leads_to = .{ .from = LinkState.isSent, .to = LinkState.isDelivered } },
    };
    for (claims) |claim| {
        var clean = try Checker.check(testing.allocator, .{ .fairness = &strongly_fair }, claim);
        defer clean.deinit(testing.allocator);
        try clean.assertProved();

        var planted = try Buggy.check(testing.allocator, .{ .fairness = &strongly_fair }, claim);
        defer planted.deinit(testing.allocator);
        try testing.expectEqual(Status.violated, planted.status);
        try testing.expectEqual(bfs.BfsStatus.completed, planted.exploration.status);
        try expectLasso(Link(true), LinkAction, planted.lasso.?, LinkState.isDelivered);
    }
}

test "liveness: leads_to is vacuous when its trigger is never reached, and truncation is never a proof" {
    var vacuous = try Checker.check(testing.allocator, .{ .fairness = &strongly_fair }, .{
        .leads_to = .{ .from = LinkState.isUnreachable, .to = LinkState.isDelivered },
    });
    defer vacuous.deinit(testing.allocator);
    try testing.expectEqual(Status.vacuous, vacuous.status);
    try testing.expectError(error.RequiredSiteUnreached, vacuous.assertProved());

    var truncated = try Checker.check(testing.allocator, .{ .fairness = &strongly_fair, .max_depth = 1 }, delivery);
    defer truncated.deinit(testing.allocator);
    try testing.expectEqual(Status.bounded, truncated.status);
    try testing.expectError(error.ExplorationTruncated, truncated.assertProved());

    try testing.expectError(error.InvalidStateBound, Checker.check(testing.allocator, .{ .max_states = 0 }, delivery));
    const too_many: [liveness.MAX_FAIRNESS + 1]Checker.Constraint = @splat(fair(.send, .weak));
    try testing.expectError(error.TooManyFairnessConstraints, Checker.check(testing.allocator, .{ .fairness = &too_many }, delivery));
}

const ChainAction = enum { next };

fn Chain(comptime length: u32, comptime stuck_at: ?u32) type {
    return struct {
        pub const State = struct { at: u32 = 0 };

        pub fn init() State {
            return .{};
        }

        pub fn isTerminal(state: *const State) bool {
            return isDone(state) or state.at == stuck_at;
        }

        pub fn actions(_: *const State, out: []ChainAction) []const ChainAction {
            out[0] = .next;
            return out[0..1];
        }

        pub fn step(state: *State, _: ChainAction) void {
            state.at += 1;
        }

        fn isDone(state: *const State) bool {
            return state.at == length;
        }
    };
}

test "liveness: stopping in a terminal state counts as stuttering there forever" {
    inline for ([_]?u32{ null, 3 }) |stuck_at| {
        const Model = Chain(8, stuck_at);
        const ChainChecker = liveness.LivenessChecker(Model, ChainAction);
        const always_moves = struct {
            fn matches(_: ChainAction) bool {
                return true;
            }
        }.matches;
        var result = try ChainChecker.check(testing.allocator, .{
            .fairness = &.{.{ .name = "next", .strength = .weak, .matches = always_moves }},
        }, .{ .eventually = Model.isDone });
        defer result.deinit(testing.allocator);
        if (stuck_at == null) {
            try result.assertProved();
        } else {
            try testing.expectEqual(Status.violated, result.status);
            try testing.expectEqual(@as(usize, 3), result.lasso.?.prefix.len);
            try testing.expectEqual(@as(usize, 0), result.lasso.?.cycle.len);
        }
    }
}

test "liveness: a 50000-state chain is walked without recursion" {
    const length = 50_000;
    const Model = Chain(length, null);
    var result = try liveness.LivenessChecker(Model, ChainAction).check(testing.allocator, .{
        .max_states = length + 1,
        .max_depth = length,
        .fairness = &.{},
    }, .{ .eventually = Model.isDone });
    defer result.deinit(testing.allocator);
    try result.assertProved();
    try testing.expectEqual(@as(usize, length + 1), result.exploration.explored_states);
}

test "liveness: check frees everything on every allocation failure" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var result = try Buggy.check(allocator, .{ .fairness = &strongly_fair }, delivery);
            defer result.deinit(allocator);
            try testing.expectEqual(Status.violated, result.status);
        }
    }.run, .{});
}

const RandomAction = enum { a, b, c };
const random_states = 5;

const RandomModel = struct {
    pub const State = struct { at: u8 = 0 };

    var next: [random_states][3]?u8 = undefined;
    var target: [random_states]bool = undefined;

    pub fn init() State {
        return .{};
    }

    pub fn isTerminal(state: *const State) bool {
        return std.mem.allEqual(?u8, &next[state.at], null);
    }

    pub fn actions(_: *const State, out: []RandomAction) []const RandomAction {
        out[0..3].* = .{ .a, .b, .c };
        return out[0..3];
    }

    pub fn step(state: *State, action: RandomAction) bool {
        state.at = next[state.at][@backingInt(action)] orelse return false;
        return true;
    }

    fn isTarget(state: *const State) bool {
        return target[state.at];
    }

    fn reach(from: u8, allowed: u8) u8 {
        var seen = @as(u8, 1) << @intCast(from);
        for (0..random_states) |_| {
            for (0..random_states) |state| {
                if (seen & (@as(u8, 1) << @intCast(state)) == 0) continue;
                for (next[state]) |maybe| if (maybe) |to| {
                    seen |= (@as(u8, 1) << @intCast(to)) & allowed;
                };
            }
        }
        return seen;
    }

    fn isFairLoop(set: u8, strengths: [3]?liveness.Strength) bool {
        var any: [3]bool = @splat(false);
        var all: [3]bool = @splat(true);
        var taken: [3]bool = @splat(false);
        var cyclic = false;
        for (0..random_states) |state| {
            if (set & (@as(u8, 1) << @intCast(state)) == 0) continue;
            if (reach(@intCast(state), set) != set) return false;
            if (isTerminal(&.{ .at = @intCast(state) })) cyclic = true;
            for (next[state], 0..) |maybe, action| {
                any[action] = any[action] or maybe != null;
                all[action] = all[action] and maybe != null;
                const to = maybe orelse continue;
                if (set & (@as(u8, 1) << @intCast(to)) == 0) continue;
                cyclic = true;
                taken[action] = true;
            }
        }
        for (strengths, 0..) |strength, action| {
            const owed = switch (strength orelse continue) {
                .weak => all[action],
                .strong => any[action],
            };
            if (owed and !taken[action]) return false;
        }
        return cyclic;
    }

    fn bruteForceViolated(strengths: [3]?liveness.Strength) bool {
        var pending: u8 = 0;
        for (target, 0..) |hit, state| {
            if (!hit) pending |= @as(u8, 1) << @intCast(state);
        }
        if (pending & 1 == 0) return false;
        const reachable = reach(0, pending);
        for (1..@as(u8, 1) << random_states) |set| {
            const subset: u8 = @intCast(set);
            if (subset & ~reachable == 0 and isFairLoop(subset, strengths)) return true;
        }
        return false;
    }
};

test "liveness agrees with brute force over random graphs and fairness" {
    const RandomChecker = liveness.LivenessChecker(RandomModel, RandomAction);
    const matchers = [3]*const fn (RandomAction) bool{
        struct {
            fn matches(action: RandomAction) bool {
                return action == .a;
            }
        }.matches,
        struct {
            fn matches(action: RandomAction) bool {
                return action == .b;
            }
        }.matches,
        struct {
            fn matches(action: RandomAction) bool {
                return action == .c;
            }
        }.matches,
    };
    var prng = std.Random.DefaultPrng.init(0x5cc);
    const random = prng.random();
    var verdicts: [2]usize = @splat(0);
    for (0..3_000) |_| {
        for (&RandomModel.next) |*row| for (row) |*slot| {
            slot.* = if (random.boolean()) random.uintLessThan(u8, random_states) else null;
        };
        for (&RandomModel.target) |*hit| hit.* = random.uintLessThan(u8, 4) == 0;
        var strengths: [3]?liveness.Strength = @splat(null);
        var constraints: [3]RandomChecker.Constraint = undefined;
        var len: usize = 0;
        for (&strengths, matchers) |*strength, matches| {
            if (random.uintLessThan(u8, 4) == 0) continue;
            strength.* = if (random.boolean()) .weak else .strong;
            constraints[len] = .{ .name = "action", .strength = strength.*.?, .matches = matches };
            len += 1;
        }
        var result = try RandomChecker.check(testing.allocator, .{ .fairness = constraints[0..len] }, .{ .eventually = RandomModel.isTarget });
        defer result.deinit(testing.allocator);
        const expected = RandomModel.bruteForceViolated(strengths);
        verdicts[@intFromBool(expected)] += 1;
        try testing.expectEqual(if (expected) Status.violated else Status.holds, result.status);
        if (result.lasso) |lasso| try expectLasso(RandomModel, RandomAction, lasso, RandomModel.isTarget);
    }
    try testing.expect(verdicts[0] > 500 and verdicts[1] > 500);
}

test "liveness: a State with a canonicalView at any depth is rejected, because merged states can hide a cycle" {
    const Viewed = struct {
        shown: u8 = 0,
        hidden: u8 = 0,

        pub fn canonicalView(self: *const @This()) u8 {
            return self.shown;
        }
    };
    const ViewedTag = enum {
        a,
        b,

        pub fn canonicalView(_: *const @This()) u8 {
            return 0;
        }
    };
    const Plain = struct { level: ?[2]u8 = null, mode: union(enum) { idle, busy: LinkState } = .idle };
    inline for (.{
        Viewed,
        ViewedTag,
        struct { inner: Viewed },
        ?Viewed,
        [2]Viewed,
        anyerror!Viewed,
        union(enum) { idle, busy: struct { cells: [1]?Viewed } },
        union(ViewedTag) { a, b },
        struct { inner: ?union(ViewedTag) { a: u8, b } },
    }) |StateT| {
        const reason = liveness.unsupportedModelReason(struct {
            pub const State = StateT;
        });
        try testing.expect(std.mem.find(u8, reason.?, "canonicalView") != null);
    }
    try testing.expectEqual(null, liveness.unsupportedModelReason(struct {
        pub const State = Plain;
    }));
    const reduced = liveness.unsupportedModelReason(struct {
        pub const State = Plain;
        pub fn canonicalize(_: *State) void {}
    });
    try testing.expect(std.mem.find(u8, reduced.?, "canonicalize") != null);
}
