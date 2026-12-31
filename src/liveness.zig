const std = @import("std");
const bfs = @import("bfs.zig");
const hash = @import("hash.zig");
const trace = @import("trace.zig");

pub const MAX_STATES: usize = 1 << 20;
pub const MAX_FAIRNESS: usize = 64;

pub const Strength = enum { weak, strong };

pub const Status = enum {
    holds,
    violated,
    vacuous,
    bounded,
    exploration_failed,
};

pub const Error = error{ OutOfMemory, InvalidStateBound, TooManyFairnessConstraints };
pub const ProofError = bfs.ProofError || error{LivenessViolated};

pub fn Property(comptime State: type) type {
    const Predicate = *const fn (*const State) bool;
    return union(enum) {
        eventually: Predicate,
        always_eventually: Predicate,
        leads_to: struct { from: Predicate, to: Predicate },
    };
}

pub fn Fairness(comptime Action: type) type {
    return struct {
        name: []const u8,
        strength: Strength,
        matches: *const fn (Action) bool,
    };
}

fn GraphAnalysis(comptime State: type, comptime Action: type) type {
    const Edge = bfs.GraphEdge(Action);
    return struct {
        const Self = @This();
        const none: u32 = std.math.maxInt(u32);
        const no_edge: usize = std.math.maxInt(usize);

        const Visit = struct { state: u32, cursor: usize };

        const Summary = struct {
            enabled_any: u64 = 0,
            enabled_all: u64 = std.math.maxInt(u64),
            taken: u64 = 0,
            cyclic: bool = false,
        };

        const Route = struct { start: u32, end: u32 };

        arena: std.mem.Allocator,
        edges: []const Edge,
        fairness: []const Fairness(Action),
        weak: u64 = 0,
        strong: u64 = 0,
        first_edge: []usize,
        enabled: []u64,
        component: []u32,
        index: []u32,
        low: []u32,
        stack: []u32,
        visits: []Visit,
        summaries: []Summary,
        seen: []bool,
        via: []usize,
        queue: []u32,

        fn init(arena: std.mem.Allocator, graph: *const bfs.StateGraph(State, Action), fairness: []const Fairness(Action)) error{OutOfMemory}!Self {
            const count = graph.states.len;
            var self: Self = .{
                .arena = arena,
                .edges = graph.edges,
                .fairness = fairness,
                .first_edge = try arena.alloc(usize, count + 1),
                .enabled = try arena.alloc(u64, count),
                .component = try arena.alloc(u32, count),
                .index = try arena.alloc(u32, count),
                .low = try arena.alloc(u32, count),
                .stack = try arena.alloc(u32, count),
                .visits = try arena.alloc(Visit, count),
                .summaries = try arena.alloc(Summary, count),
                .seen = try arena.alloc(bool, count),
                .via = try arena.alloc(usize, count),
                .queue = try arena.alloc(u32, count),
            };
            for (fairness, 0..) |constraint, i| switch (constraint.strength) {
                .weak => self.weak |= bit(i),
                .strong => self.strong |= bit(i),
            };
            @memset(self.first_edge, 0);
            @memset(self.enabled, 0);
            for (graph.edges, 0..) |edge, i| {
                std.debug.assert(i == 0 or graph.edges[i - 1].from <= edge.from);
                self.first_edge[edge.from + 1] = i + 1;
                self.enabled[edge.from] |= self.labels(edge);
            }
            for (1..count + 1) |i| self.first_edge[i] = @max(self.first_edge[i], self.first_edge[i - 1]);
            return self;
        }

        fn bit(i: usize) u64 {
            return @as(u64, 1) << @intCast(i);
        }

        fn labels(self: *const Self, edge: Edge) u64 {
            const action = edge.action orelse return 0;
            var mask: u64 = 0;
            for (self.fairness, 0..) |constraint, i| {
                if (constraint.matches(action)) mask |= bit(i);
            }
            return mask;
        }

        fn outgoing(self: *const Self, state: usize) []const Edge {
            return self.edges[self.first_edge[state]..self.first_edge[state + 1]];
        }

        fn openVisit(self: *Self, state: u32, order: *u32, stack_len: *usize, visit_len: *usize) void {
            self.index[state] = order.*;
            self.low[state] = order.*;
            order.* += 1;
            self.stack[stack_len.*] = state;
            stack_len.* += 1;
            self.visits[visit_len.*] = .{ .state = state, .cursor = self.first_edge[state] };
            visit_len.* += 1;
        }

        fn findComponents(self: *Self, active: []const bool) u32 {
            @memset(self.index, none);
            @memset(self.component, none);
            var order: u32 = 0;
            var component_count: u32 = 0;
            var stack_len: usize = 0;
            var visit_len: usize = 0;
            for (0..active.len) |root| {
                if (!active[root] or self.index[root] != none) continue;
                self.openVisit(@intCast(root), &order, &stack_len, &visit_len);
                while (visit_len > 0) {
                    const visit = &self.visits[visit_len - 1];
                    const state = visit.state;
                    if (visit.cursor < self.first_edge[state + 1]) {
                        const target = self.edges[visit.cursor].to;
                        visit.cursor += 1;
                        const to = target orelse continue;
                        if (!active[to]) continue;
                        if (self.index[to] == none) {
                            self.openVisit(to, &order, &stack_len, &visit_len);
                        } else if (self.component[to] == none) {
                            self.low[state] = @min(self.low[state], self.index[to]);
                        }
                        continue;
                    }
                    visit_len -= 1;
                    if (visit_len > 0) {
                        const parent = self.visits[visit_len - 1].state;
                        self.low[parent] = @min(self.low[parent], self.low[state]);
                    }
                    if (self.low[state] != self.index[state]) continue;
                    while (true) {
                        stack_len -= 1;
                        const member = self.stack[stack_len];
                        self.component[member] = component_count;
                        if (member == state) break;
                    }
                    component_count += 1;
                }
            }
            return component_count;
        }

        fn findFairComponent(self: *Self, active: []bool) ?u32 {
            while (true) {
                const count = self.findComponents(active);
                if (count == 0) return null;
                const summaries = self.summaries[0..count];
                @memset(summaries, .{});
                for (self.component, 0..) |id, state| {
                    if (id == none) continue;
                    const summary = &summaries[id];
                    summary.enabled_any |= self.enabled[state];
                    summary.enabled_all &= self.enabled[state];
                    for (self.outgoing(state)) |edge| {
                        const to = edge.to orelse continue;
                        if (self.component[to] != id) continue;
                        summary.cyclic = true;
                        summary.taken |= self.labels(edge);
                    }
                }
                for (summaries, 0..) |summary, id| {
                    const starved = (self.weak & summary.enabled_all) | (self.strong & summary.enabled_any);
                    if (summary.cyclic and starved & ~summary.taken == 0) return @intCast(id);
                }
                for (self.component, 0..) |id, state| {
                    if (id == none) continue;
                    const summary = summaries[id];
                    const dead = !summary.cyclic or self.weak & summary.enabled_all & ~summary.taken != 0;
                    const starves_strong = self.strong & self.enabled[state] & ~summary.taken != 0;
                    if (dead or starves_strong) active[state] = false;
                }
            }
        }

        fn search(self: *Self, sources: []const u32, allowed: ?[]const bool, goals: []const bool, trail: *std.ArrayList(usize)) error{OutOfMemory}!?Route {
            @memset(self.seen, false);
            var tail: usize = 0;
            for (sources) |source| {
                if (self.seen[source]) continue;
                self.seen[source] = true;
                self.via[source] = no_edge;
                self.queue[tail] = source;
                tail += 1;
            }
            var head: usize = 0;
            while (head < tail) : (head += 1) {
                const state = self.queue[head];
                if (goals[state]) {
                    const base = trail.items.len;
                    var walk = state;
                    while (self.via[walk] != no_edge) : (walk = self.edges[self.via[walk]].from) {
                        try trail.append(self.arena, self.via[walk]);
                    }
                    std.mem.reverse(usize, trail.items[base..]);
                    return .{ .start = walk, .end = state };
                }
                for (self.first_edge[state]..self.first_edge[state + 1]) |edge_idx| {
                    const to = self.edges[edge_idx].to orelse continue;
                    if (self.seen[to]) continue;
                    if (allowed) |mask| if (!mask[to]) continue;
                    self.seen[to] = true;
                    self.via[to] = edge_idx;
                    self.queue[tail] = to;
                    tail += 1;
                }
            }
            return null;
        }

        fn searchOne(self: *Self, from: u32, allowed: ?[]const bool, goal: u32, trail: *std.ArrayList(usize)) error{OutOfMemory}!void {
            const goals = try self.arena.alloc(bool, self.seen.len);
            defer self.arena.free(goals);
            @memset(goals, false);
            goals[goal] = true;
            const route = try self.search(&.{from}, allowed, goals, trail);
            std.debug.assert(route != null);
        }

        fn internalEdge(self: *const Self, members: []const bool, wanted: u64) usize {
            for (self.edges, 0..) |edge, i| {
                const to = edge.to orelse continue;
                if (members[edge.from] and members[to] and self.labels(edge) & wanted == wanted) return i;
            }
            unreachable;
        }

        fn fairCycle(self: *Self, members: []const bool, summary: Summary, entry: u32, trail: *std.ArrayList(usize)) error{OutOfMemory}!void {
            var current = entry;
            var walked: u64 = 0;
            for (0..self.fairness.len) |i| {
                const constraint = bit(i);
                if (walked & constraint != 0 or summary.enabled_any & constraint == 0) continue;
                if (summary.taken & constraint != 0) {
                    const edge_idx = self.internalEdge(members, constraint);
                    try self.searchOne(current, members, self.edges[edge_idx].from, trail);
                    try trail.append(self.arena, edge_idx);
                    current = self.edges[edge_idx].to.?;
                } else {
                    const idle = for (members, 0..) |member, state| {
                        if (member and self.enabled[state] & constraint == 0) break state;
                    } else unreachable;
                    try self.searchOne(current, members, @intCast(idle), trail);
                    current = @intCast(idle);
                }
                for (trail.items) |edge_idx| walked |= self.labels(self.edges[edge_idx]);
            }
            if (trail.items.len == 0) {
                const first = for (self.first_edge[current]..self.first_edge[current + 1]) |edge_idx| {
                    const to = self.edges[edge_idx].to orelse continue;
                    if (members[to]) break edge_idx;
                } else unreachable;
                try trail.append(self.arena, first);
                current = self.edges[first].to.?;
            }
            try self.searchOne(current, members, entry, trail);
        }
    };
}

pub fn unsupportedModelReason(comptime Model: type) ?[]const u8 {
    if (@hasDecl(Model, "canonicalize")) {
        return "declares canonicalize, but symmetry reduction does not preserve per-action fairness; check a model without it";
    }
    if (!hash.isLosslessType(Model.State)) {
        return "has a State with a canonicalView, which can merge distinct states and hide a cycle; check a State without one";
    }
    return null;
}

pub fn LivenessChecker(comptime Model: type, comptime Action: type) type {
    comptime {
        if (unsupportedModelReason(Model)) |reason| {
            @compileError("liveness: " ++ @typeName(Model) ++ " " ++ reason);
        }
    }
    const State = Model.State;
    const Checker = bfs.BfsModelChecker(Model, Action);
    const Step = trace.TraceStep(Action);
    const Analysis = GraphAnalysis(State, Action);

    return struct {
        pub const Constraint = Fairness(Action);
        pub const Claim = Property(State);

        pub const Config = struct {
            initial_state: ?State = null,
            max_states: usize = 4096,
            max_depth: u32 = 32,
            fairness: []const Constraint = &.{},
        };

        pub const Lasso = struct {
            prefix: []Step,
            cycle: []Step,

            pub fn deinit(self: *Lasso, allocator: std.mem.Allocator) void {
                allocator.free(self.prefix);
                allocator.free(self.cycle);
                self.* = .{ .prefix = &.{}, .cycle = &.{} };
            }
        };

        pub const Result = struct {
            status: Status,
            exploration: Checker.Result,
            lasso: ?Lasso = null,

            pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
                if (self.lasso) |*lasso| lasso.deinit(allocator);
                self.lasso = null;
                self.exploration.deinit(allocator);
            }

            pub fn assertProved(self: *const Result) ProofError!void {
                if (self.status == .violated) return error.LivenessViolated;
                try self.exploration.assertProved();
                if (self.status != .holds) return error.RequiredSiteUnreached;
            }

            pub fn writeSummary(self: *const Result, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                try writer.print("liveness status={s}", .{@tagName(self.status)});
                if (self.lasso) |lasso| {
                    for ([_][]const Step{ lasso.prefix, lasso.cycle }, [_][]const u8{ "prefix", "cycle" }) |steps, name| {
                        try writer.print(" {s}=[", .{name});
                        for (steps, 0..) |step, i| {
                            if (i > 0) try writer.writeAll(", ");
                            try bfs.writeActionLabel(Action, writer, step.action);
                        }
                        try writer.writeByte(']');
                    }
                }
                try writer.writeByte(' ');
                try self.exploration.writeSummary(writer);
            }

            pub fn format(self: Result, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                return self.writeSummary(writer);
            }
        };

        fn toSteps(allocator: std.mem.Allocator, edges: []const bfs.GraphEdge(Action), trails: []const []const usize) error{OutOfMemory}![]Step {
            var steps: std.ArrayList(Step) = .empty;
            errdefer steps.deinit(allocator);
            for (trails) |trail| for (trail) |edge_idx| {
                const action = edges[edge_idx].action orelse continue;
                try steps.append(allocator, .{ .action = action, .fault_plan = bfs.faultPlanForAction(Model, action) });
            };
            return steps.toOwnedSlice(allocator);
        }

        const Finding = union(enum) { none, vacuous, lasso: Lasso };

        fn findViolation(allocator: std.mem.Allocator, graph: *const Checker.Graph, constraints: []const Constraint, claim: Claim) error{OutOfMemory}!Finding {
            var arena_state: std.heap.ArenaAllocator = .init(allocator);
            defer arena_state.deinit();
            const arena = arena_state.allocator();

            const states = graph.states;
            const region = try arena.alloc(bool, states.len);
            var starts: std.ArrayList(u32) = .empty;
            var triggered = claim != .leads_to;
            for (states, region, 0..) |*state, *pending, i| {
                const starts_here = switch (claim) {
                    .eventually => |target| blk: {
                        pending.* = !target(state);
                        break :blk i == 0;
                    },
                    .always_eventually => |target| blk: {
                        pending.* = !target(state);
                        break :blk true;
                    },
                    .leads_to => |pair| blk: {
                        pending.* = !pair.to(state);
                        break :blk pair.from(state);
                    },
                };
                triggered = triggered or starts_here;
                if (starts_here and pending.*) try starts.append(arena, @intCast(i));
            }
            if (!triggered) return .vacuous;

            var analysis: Analysis = try .init(arena, graph, constraints);
            const members = try arena.alloc(bool, states.len);
            @memset(members, false);
            var approach: std.ArrayList(usize) = .empty;
            _ = try analysis.search(starts.items, region, members, &approach);
            const active = try arena.dupe(bool, analysis.seen);

            const id = analysis.findFairComponent(active) orelse return .none;
            for (members, analysis.component) |*member, component| member.* = component == id;

            const route = (try analysis.search(starts.items, region, members, &approach)).?;
            var prefix: std.ArrayList(usize) = .empty;
            try analysis.searchOne(0, null, route.start, &prefix);
            var cycle: std.ArrayList(usize) = .empty;
            try analysis.fairCycle(members, analysis.summaries[id], route.end, &cycle);

            const prefix_steps = try toSteps(allocator, graph.edges, &.{ prefix.items, approach.items });
            errdefer allocator.free(prefix_steps);
            return .{ .lasso = .{
                .prefix = prefix_steps,
                .cycle = try toSteps(allocator, graph.edges, &.{cycle.items}),
            } };
        }

        pub fn check(allocator: std.mem.Allocator, config: Config, claim: Claim) Error!Result {
            if (config.max_states == 0 or config.max_states > MAX_STATES) return error.InvalidStateBound;
            if (config.fairness.len > MAX_FAIRNESS) return error.TooManyFairnessConstraints;

            var graph: Checker.Graph = .{};
            defer graph.deinit(allocator);
            var exploration = try Checker.checkWithGraph(allocator, .{
                .initial_state = config.initial_state,
                .max_states = config.max_states,
                .max_depth = config.max_depth,
            }, &graph);
            errdefer exploration.deinit(allocator);

            const clean: Status = switch (exploration.proof()) {
                .proved => .holds,
                .bounded => .bounded,
                .vacuous => .vacuous,
                .refuted, .unsound => return .{ .status = .exploration_failed, .exploration = exploration },
            };
            return switch (try findViolation(allocator, &graph, config.fairness, claim)) {
                .none => .{ .status = clean, .exploration = exploration },
                .vacuous => .{ .status = if (clean == .holds) .vacuous else clean, .exploration = exploration },
                .lasso => |lasso| .{ .status = .violated, .exploration = exploration, .lasso = lasso },
            };
        }
    };
}

test {
    _ = @import("liveness_tests.zig");
}
