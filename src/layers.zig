const std = @import("std");
const hash = @import("hash.zig");
const sim_net = @import("sim_net.zig");

pub const NodeId = sim_net.NodeId;

pub const ppm_scale: u32 = 1_000_000;
pub const max_duplicate_layers: usize = 4;

pub const LayerError = error{
    QueueFull,
    ClockOverflow,
};

pub const ConfigError = error{InvalidConfig};

pub const ScriptError = error{
    TraceIncomplete,
    TraceTruncated,
    ScriptFull,
};

pub const LayerKind = enum(u8) {
    latency = 1,
    drop = 2,
    reorder = 3,
    duplicate = 4,
    record_trace = 5,
};

pub const LayerSlot = struct {
    seed: u64 = 0,
    occurrence: u8 = 0,
};

pub const Hold = struct {
    after_packets: u32 = 0,
    hold_ns: u64,
};

pub const Action = union(enum(u8)) {
    delay_ns: u64,
    drop,
    hold: Hold,
    copies: u8,
};

pub const Decision = struct {
    id: u64,
    copy: u32 = 0,
    occurrence: u8 = 0,
    action: Action,

    pub const Identity = struct {
        id: u64,
        copy: u32,
        occurrence: u8,
        action: std.meta.Tag(Action),
    };

    pub fn identity(self: Decision) Identity {
        return .{ .id = self.id, .copy = self.copy, .occurrence = self.occurrence, .action = self.action };
    }
};

pub const EventKind = enum(u8) {
    send = 0,
    deliver = 1,
    delay = 2,
    drop = 3,
    hold = 4,
    release = 5,
    duplicate = 6,
};

pub const Event = struct {
    kind: EventKind,
    occurrence: u8 = 0,
    from: NodeId,
    to: NodeId,
    copy: u32,
    count: u32 = 0,
    id: u64,
    at_ns: u64,
    value_ns: u64 = 0,
    payload_hash: u64 = 0,

    pub fn decision(self: Event) ?Decision {
        const action: Action = switch (self.kind) {
            .send, .deliver, .release => return null,
            .delay => .{ .delay_ns = self.value_ns },
            .drop => .drop,
            .hold => .{ .hold = .{ .after_packets = self.count, .hold_ns = self.value_ns } },
            .duplicate => .{ .copies = @intCast(self.count) },
        };
        return .{ .id = self.id, .copy = self.copy, .occurrence = self.occurrence, .action = action };
    }

    pub fn format(self: Event, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{s} id={d} copy={d} {d}->{d} at_ns={d} value_ns={d} count={d} occurrence={d} payload=0x{x:0>16}", .{
            @tagName(self.kind),
            self.id,
            self.copy,
            self.from,
            self.to,
            self.at_ns,
            self.value_ns,
            self.count,
            self.occurrence,
            self.payload_hash,
        });
    }
};

pub fn Packet(comptime Msg: type) type {
    comptime {
        if (!sim_net.isOwnedCanonicalMessage(Msg)) {
            @compileError("layers.Packet: '" ++ @typeName(Msg) ++ "' must be pointer-free and satisfy sinebar.isCanonicalType");
        }
    }
    return struct {
        id: u64,
        copy: u32 = 0,
        from: NodeId,
        to: NodeId,
        ready_at_ns: u64 = 0,
        payload: Msg,
    };
}

pub fn Datagram(comptime max_len: usize) type {
    comptime {
        if (max_len == 0 or max_len > std.math.maxInt(u16)) {
            @compileError("layers.Datagram: max_len must be in 1..=65535");
        }
    }
    return struct {
        const Self = @This();

        pub const capacity: usize = max_len;

        len: u16 = 0,
        buf: [max_len]u8 = @splat(0),

        pub fn fromSlice(bytes: []const u8) error{DatagramTooLong}!Self {
            if (bytes.len > max_len) return error.DatagramTooLong;
            var self: Self = .{ .len = @intCast(bytes.len) };
            @memcpy(self.buf[0..bytes.len], bytes);
            return self;
        }

        pub fn slice(self: *const Self) []const u8 {
            return self.buf[0..self.len];
        }

        pub fn canonicalView(self: *const Self) []const u8 {
            return self.slice();
        }
    };
}

pub fn transportProblem(comptime T: type) ?[]const u8 {
    comptime {
        const name = "layers: transport '" ++ @typeName(T) ++ "' ";
        if (@typeInfo(T) != .@"struct") return name ++ "must be a struct";
        if (!@hasDecl(T, "Message") or @TypeOf(T.Message) != type) {
            return name ++ "must declare pub const Message: type";
        }
        if (!@hasDecl(T, "SendError") or @TypeOf(T.SendError) != type or @typeInfo(T.SendError) != .error_set) {
            return name ++ "must declare pub const SendError as an error set";
        }
        if (!sim_net.isOwnedCanonicalMessage(T.Message)) {
            return name ++ "has a Message that is not pointer-free and canonical";
        }
        const P = Packet(T.Message);
        if (!@hasDecl(T, "send") or @TypeOf(T.send) != fn (*T, u64, P) T.SendError!void) {
            return name ++ "must declare pub fn send(self: *Self, now_ns: u64, packet: layers.Packet(Message)) SendError!void";
        }
        if (!@hasDecl(T, "poll") or @TypeOf(T.poll) != fn (*T, u64) ?P) {
            return name ++ "must declare pub fn poll(self: *Self, now_ns: u64) ?layers.Packet(Message)";
        }
        if (!@hasDecl(T, "nextDeadlineNs") or @TypeOf(T.nextDeadlineNs) != fn (*const T) ?u64) {
            return name ++ "must declare pub fn nextDeadlineNs(self: *const Self) ?u64";
        }
        if (!@hasDecl(T, "note") or @TypeOf(T.note) != fn (*T, Event) void) {
            return name ++ "must declare pub fn note(self: *Self, event: layers.Event) void";
        }
        return null;
    }
}

pub fn assertTransport(comptime T: type) void {
    comptime {
        if (transportProblem(T)) |problem| @compileError(problem);
    }
}

pub fn layerKinds(comptime T: type) []const LayerKind {
    return if (@hasDecl(T, "layer_kinds")) T.layer_kinds else &.{};
}

fn seesEveryFault(comptime kinds_below: []const LayerKind) bool {
    for (kinds_below) |kind| {
        if (kind != .record_trace) return false;
    }
    return true;
}

fn innerStall(inner: anytype) ?@TypeOf(inner.*).SendError {
    return if (@hasDecl(@TypeOf(inner.*), "stalledError")) inner.stalledError() else null;
}

pub fn PacketQueue(comptime Msg: type, comptime capacity: usize) type {
    comptime {
        if (capacity == 0) @compileError("layers.PacketQueue: capacity must be at least 1");
    }
    return struct {
        const Self = @This();

        pub const Message = Msg;
        pub const SendError = error{QueueFull};

        const Slot = struct {
            arrival: u64,
            packet: Packet(Msg),
        };

        slots: [capacity]Slot = undefined,
        len: usize = 0,
        next_arrival: u64 = 0,

        pub fn send(self: *Self, now_ns: u64, packet: Packet(Msg)) SendError!void {
            _ = now_ns;
            if (self.len == capacity) return error.QueueFull;
            self.slots[self.len] = .{ .arrival = self.next_arrival, .packet = packet };
            self.len += 1;
            self.next_arrival += 1;
        }

        pub fn poll(self: *Self, now_ns: u64) ?Packet(Msg) {
            const index = self.firstIndex() orelse return null;
            if (self.slots[index].packet.ready_at_ns > now_ns) return null;
            const packet = self.slots[index].packet;
            self.len -= 1;
            if (index != self.len) self.slots[index] = self.slots[self.len];
            return packet;
        }

        pub fn nextDeadlineNs(self: *const Self) ?u64 {
            const index = self.firstIndex() orelse return null;
            return self.slots[index].packet.ready_at_ns;
        }

        pub fn note(self: *Self, event: Event) void {
            _ = self;
            _ = event;
        }

        fn firstIndex(self: *const Self) ?usize {
            if (self.len == 0) return null;
            var best: usize = 0;
            for (self.slots[1..self.len], 1..) |*slot, index| {
                const lead = &self.slots[best];
                if (slot.packet.ready_at_ns < lead.packet.ready_at_ns or
                    (slot.packet.ready_at_ns == lead.packet.ready_at_ns and slot.arrival < lead.arrival))
                {
                    best = index;
                }
            }
            return best;
        }
    };
}

fn absorb(state: u64, value: u64) u64 {
    var mixer = std.Random.SplitMix64.init(state ^ value);
    return mixer.next();
}

pub fn layerSeed(root_seed: u64, kind: LayerKind, occurrence: u8) u64 {
    return absorb(absorb(absorb(hash.default_seed, root_seed), @backingInt(kind)), occurrence);
}

const Lane = enum(u8) {
    chance = 0,
    amount = 1,
};

fn draw(seed: u64, id: u64, copy: u32, lane: Lane) u64 {
    return absorb(absorb(absorb(seed, id), copy), @backingInt(lane));
}

fn scaleTo(random: u64, limit: u64) u64 {
    return @intCast((@as(u128, random) * limit) >> 64);
}

fn upTo(random: u64, max: u64) u64 {
    if (max == std.math.maxInt(u64)) return random;
    return scaleTo(random, max + 1);
}

fn chance(slot: LayerSlot, id: u64, copy: u32, ppm: u32) bool {
    return scaleTo(draw(slot.seed, id, copy, .chance), ppm_scale) < ppm;
}

fn scriptedAction(
    comptime tag: std.meta.Tag(Action),
    script: []const Decision,
    slot: LayerSlot,
    id: u64,
    copy: u32,
) ?@FieldType(Action, @tagName(tag)) {
    for (script) |entry| {
        if (entry.id == id and entry.copy == copy and entry.occurrence == slot.occurrence and entry.action == tag) {
            return @field(entry.action, @tagName(tag));
        }
    }
    return null;
}

fn eventFor(kind: EventKind, slot: LayerSlot, now_ns: u64, packet: anytype) Event {
    return .{
        .kind = kind,
        .occurrence = slot.occurrence,
        .from = packet.from,
        .to = packet.to,
        .copy = packet.copy,
        .id = packet.id,
        .at_ns = now_ns,
    };
}

pub fn Mode(comptime Seeded: type) type {
    return union(enum) {
        seeded: Seeded,
        scripted: []const Decision,
    };
}

pub const Latency = struct {
    pub const kind: LayerKind = .latency;
    pub const Config = Mode(struct {
        fixed_ns: u64 = 0,
        jitter_ns: u64 = 0,
    });

    pub fn Wrap(comptime Inner: type) type {
        assertTransport(Inner);
        return struct {
            const Self = @This();

            pub const Message = Inner.Message;
            pub const SendError = LayerError || Inner.SendError;
            pub const layer_kinds: []const LayerKind = &[_]LayerKind{kind} ++ layerKinds(Inner);

            inner: Inner,
            slot: LayerSlot,
            config: Config,

            pub fn init(inner: Inner, slot: LayerSlot, config: Config) ConfigError!Self {
                var self: Self = undefined;
                self.inner = inner;
                try self.configure(slot, config);
                return self;
            }

            fn configure(self: *Self, slot: LayerSlot, config: Config) ConfigError!void {
                self.slot = slot;
                self.config = config;
            }

            pub fn send(self: *Self, now_ns: u64, packet: Packet(Message)) SendError!void {
                const delay_ns = try self.decide(packet.id, packet.copy);
                if (delay_ns == 0) return self.inner.send(now_ns, packet);
                var delayed = packet;
                delayed.ready_at_ns = std.math.add(u64, @max(now_ns, packet.ready_at_ns), delay_ns) catch {
                    return error.ClockOverflow;
                };
                try self.inner.send(now_ns, delayed);
                var event = eventFor(.delay, self.slot, now_ns, packet);
                event.value_ns = delay_ns;
                self.inner.note(event);
            }

            pub fn poll(self: *Self, now_ns: u64) ?Packet(Message) {
                return self.inner.poll(now_ns);
            }

            pub fn nextDeadlineNs(self: *const Self) ?u64 {
                return self.inner.nextDeadlineNs();
            }

            pub fn stalledError(self: *const Self) ?SendError {
                return innerStall(&self.inner);
            }

            pub fn note(self: *Self, event: Event) void {
                self.inner.note(event);
            }

            fn decide(self: *const Self, id: u64, copy: u32) error{ClockOverflow}!u64 {
                switch (self.config) {
                    .seeded => |cfg| {
                        const jitter_ns = upTo(draw(self.slot.seed, id, copy, .amount), cfg.jitter_ns);
                        return std.math.add(u64, cfg.fixed_ns, jitter_ns) catch error.ClockOverflow;
                    },
                    .scripted => |script| return scriptedAction(.delay_ns, script, self.slot, id, copy) orelse 0,
                }
            }
        };
    }
};

pub const DropPackets = struct {
    pub const kind: LayerKind = .drop;
    pub const Config = Mode(struct {
        ppm: u32 = 0,
    });

    pub fn Wrap(comptime Inner: type) type {
        assertTransport(Inner);
        return struct {
            const Self = @This();

            pub const Message = Inner.Message;
            pub const SendError = LayerError || Inner.SendError;
            pub const layer_kinds: []const LayerKind = &[_]LayerKind{kind} ++ layerKinds(Inner);

            inner: Inner,
            slot: LayerSlot,
            config: Config,

            pub fn init(inner: Inner, slot: LayerSlot, config: Config) ConfigError!Self {
                var self: Self = undefined;
                self.inner = inner;
                try self.configure(slot, config);
                return self;
            }

            fn configure(self: *Self, slot: LayerSlot, config: Config) ConfigError!void {
                if (config == .seeded and config.seeded.ppm > ppm_scale) return error.InvalidConfig;
                self.slot = slot;
                self.config = config;
            }

            pub fn send(self: *Self, now_ns: u64, packet: Packet(Message)) SendError!void {
                if (!self.decide(packet.id, packet.copy)) return self.inner.send(now_ns, packet);
                self.inner.note(eventFor(.drop, self.slot, now_ns, packet));
            }

            pub fn poll(self: *Self, now_ns: u64) ?Packet(Message) {
                return self.inner.poll(now_ns);
            }

            pub fn nextDeadlineNs(self: *const Self) ?u64 {
                return self.inner.nextDeadlineNs();
            }

            pub fn stalledError(self: *const Self) ?SendError {
                return innerStall(&self.inner);
            }

            pub fn note(self: *Self, event: Event) void {
                self.inner.note(event);
            }

            fn decide(self: *const Self, id: u64, copy: u32) bool {
                return switch (self.config) {
                    .seeded => |cfg| chance(self.slot, id, copy, cfg.ppm),
                    .scripted => |script| scriptedAction(.drop, script, self.slot, id, copy) != null,
                };
            }
        };
    }
};

pub fn Reorder(comptime capacity: usize) type {
    comptime {
        if (capacity == 0) @compileError("layers.Reorder: capacity must be at least 1");
    }
    return struct {
        pub const kind: LayerKind = .reorder;
        pub const Config = Mode(struct {
            ppm: u32 = 0,
            max_after_packets: u32 = 0,
            hold_ns: u64 = 0,
        });

        pub fn Wrap(comptime Inner: type) type {
            assertTransport(Inner);
            return struct {
                const Self = @This();

                pub const Message = Inner.Message;
                pub const SendError = LayerError || Inner.SendError;
                pub const layer_kinds: []const LayerKind = &[_]LayerKind{kind} ++ layerKinds(Inner);

                const Held = struct {
                    packet: Packet(Message),
                    arrival: u64,
                    due_ns: u64,
                    after_left: u32,
                    not_before_ns: u64,
                };

                inner: Inner,
                slot: LayerSlot,
                config: Config,
                held: [capacity]Held,
                held_len: usize,
                next_arrival: u64,
                released_ns: u64,
                blocked: ?SendError,

                pub fn init(inner: Inner, slot: LayerSlot, config: Config) ConfigError!Self {
                    var self: Self = undefined;
                    self.inner = inner;
                    try self.configure(slot, config);
                    return self;
                }

                fn configure(self: *Self, slot: LayerSlot, config: Config) ConfigError!void {
                    if (config == .seeded) {
                        const cfg = config.seeded;
                        if (cfg.ppm > ppm_scale or (cfg.ppm > 0 and cfg.hold_ns == 0)) return error.InvalidConfig;
                    }
                    self.slot = slot;
                    self.config = config;
                    self.held_len = 0;
                    self.next_arrival = 0;
                    self.released_ns = 0;
                    self.blocked = null;
                }

                pub fn send(self: *Self, now_ns: u64, packet: Packet(Message)) SendError!void {
                    try self.releaseDue(now_ns);
                    const arrival = self.next_arrival;
                    if (self.decide(packet.id, packet.copy)) |hold| {
                        if (self.held_len == capacity) return error.QueueFull;
                        const due_ns = std.math.add(u64, now_ns, hold.hold_ns) catch return error.ClockOverflow;
                        self.held[self.held_len] = .{
                            .packet = packet,
                            .arrival = arrival,
                            .due_ns = due_ns,
                            .after_left = hold.after_packets,
                            .not_before_ns = packet.ready_at_ns,
                        };
                        self.held_len += 1;
                        self.next_arrival += 1;
                        var event = eventFor(.hold, self.slot, now_ns, packet);
                        event.value_ns = hold.hold_ns;
                        event.count = hold.after_packets;
                        self.inner.note(event);
                        return;
                    }
                    try self.inner.send(now_ns, packet);
                    self.next_arrival += 1;
                    self.overtake(now_ns, arrival, packet.ready_at_ns);
                    self.releaseDue(now_ns) catch {};
                }

                pub fn poll(self: *Self, now_ns: u64) ?Packet(Message) {
                    self.releaseDue(now_ns) catch {};
                    for (0..2) |_| {
                        const packet = self.inner.poll(now_ns);
                        if (packet == null and self.blocked == null) return null;
                        self.releaseDue(now_ns) catch {};
                        if (packet != null) return packet;
                    }
                    return null;
                }

                pub fn nextDeadlineNs(self: *const Self) ?u64 {
                    const inner_ns = self.inner.nextDeadlineNs();
                    if (self.held_len == 0 or self.blocked != null) return inner_ns;
                    const due_ns = self.held[self.firstDue()].due_ns;
                    return @min(due_ns, inner_ns orelse due_ns);
                }

                pub fn stalledError(self: *const Self) ?SendError {
                    if (self.blocked) |err| {
                        if (err != error.QueueFull or self.inner.nextDeadlineNs() == null) return err;
                    }
                    return innerStall(&self.inner);
                }

                pub fn note(self: *Self, event: Event) void {
                    self.inner.note(event);
                }

                pub fn heldCount(self: *const Self) usize {
                    return self.held_len;
                }

                fn decide(self: *const Self, id: u64, copy: u32) ?Hold {
                    switch (self.config) {
                        .seeded => |cfg| {
                            if (!chance(self.slot, id, copy, cfg.ppm)) return null;
                            const after: u32 = if (cfg.max_after_packets == 0)
                                0
                            else
                                @intCast(1 + scaleTo(draw(self.slot.seed, id, copy, .amount), cfg.max_after_packets));
                            return .{ .after_packets = after, .hold_ns = cfg.hold_ns };
                        },
                        .scripted => |script| return scriptedAction(.hold, script, self.slot, id, copy),
                    }
                }

                fn firstDue(self: *const Self) usize {
                    var best: usize = 0;
                    for (self.held[1..self.held_len], 1..) |*entry, index| {
                        const lead = &self.held[best];
                        if (entry.due_ns < lead.due_ns or
                            (entry.due_ns == lead.due_ns and entry.arrival < lead.arrival))
                        {
                            best = index;
                        }
                    }
                    return best;
                }

                fn releaseDue(self: *Self, now_ns: u64) SendError!void {
                    while (self.held_len > 0) {
                        const index = self.firstDue();
                        const entry = self.held[index];
                        if (entry.due_ns > now_ns) return;
                        const release_ns = if (self.blocked != null)
                            now_ns
                        else
                            @min(now_ns, @max(entry.due_ns, self.released_ns));
                        var packet = entry.packet;
                        packet.ready_at_ns = @max(entry.not_before_ns, entry.due_ns);
                        self.inner.send(release_ns, packet) catch |err| {
                            self.blocked = err;
                            return err;
                        };
                        self.blocked = null;
                        self.released_ns = release_ns;
                        self.held_len -= 1;
                        if (index != self.held_len) self.held[index] = self.held[self.held_len];
                        var event = eventFor(.release, self.slot, release_ns, packet);
                        event.value_ns = packet.ready_at_ns;
                        self.inner.note(event);
                        self.overtake(release_ns, entry.arrival, packet.ready_at_ns);
                    }
                }

                fn overtake(self: *Self, passed_ns: u64, arrival: u64, ready_at_ns: u64) void {
                    for (self.held[0..self.held_len]) |*entry| {
                        if (entry.arrival > arrival) continue;
                        entry.not_before_ns = @max(entry.not_before_ns, ready_at_ns);
                        if (entry.after_left == 0) continue;
                        entry.after_left -= 1;
                        if (entry.after_left == 0) entry.due_ns = @min(entry.due_ns, passed_ns);
                    }
                }
            };
        }
    };
}

pub const Duplicate = struct {
    pub const kind: LayerKind = .duplicate;
    pub const Config = Mode(struct {
        ppm: u32 = 0,
        max_copies: u8 = 1,
    });

    pub fn Wrap(comptime Inner: type) type {
        assertTransport(Inner);
        return struct {
            const Self = @This();

            pub const Message = Inner.Message;
            pub const SendError = LayerError || Inner.SendError;
            pub const layer_kinds: []const LayerKind = &[_]LayerKind{kind} ++ layerKinds(Inner);

            const Owed = struct {
                packet: Packet(Message),
                sent: u8,
                copies: u8,
            };

            inner: Inner,
            slot: LayerSlot,
            config: Config,
            owed: ?Owed,
            blocked: ?SendError,

            pub fn init(inner: Inner, slot: LayerSlot, config: Config) ConfigError!Self {
                var self: Self = undefined;
                self.inner = inner;
                try self.configure(slot, config);
                return self;
            }

            fn configure(self: *Self, slot: LayerSlot, config: Config) ConfigError!void {
                if (slot.occurrence >= max_duplicate_layers) return error.InvalidConfig;
                if (config == .seeded) {
                    const cfg = config.seeded;
                    if (cfg.ppm > ppm_scale or (cfg.ppm > 0 and cfg.max_copies == 0)) return error.InvalidConfig;
                }
                self.slot = slot;
                self.config = config;
                self.owed = null;
                self.blocked = null;
            }

            pub fn send(self: *Self, now_ns: u64, packet: Packet(Message)) SendError!void {
                try self.sendOwed(now_ns);
                try self.inner.send(now_ns, packet);
                const copies = self.decide(packet.id, packet.copy);
                if (copies == 0) return;
                var event = eventFor(.duplicate, self.slot, now_ns, packet);
                event.count = copies;
                self.inner.note(event);
                self.owed = .{ .packet = packet, .sent = 0, .copies = copies };
                self.sendOwed(now_ns) catch {};
            }

            pub fn poll(self: *Self, now_ns: u64) ?Packet(Message) {
                self.sendOwed(now_ns) catch {};
                for (0..2) |_| {
                    const packet = self.inner.poll(now_ns);
                    if (packet == null and self.blocked == null) return null;
                    self.sendOwed(now_ns) catch {};
                    if (packet != null) return packet;
                }
                return null;
            }

            pub fn nextDeadlineNs(self: *const Self) ?u64 {
                return self.inner.nextDeadlineNs();
            }

            pub fn stalledError(self: *const Self) ?SendError {
                if (self.blocked) |err| {
                    if (err != error.QueueFull or self.inner.nextDeadlineNs() == null) return err;
                }
                return innerStall(&self.inner);
            }

            pub fn note(self: *Self, event: Event) void {
                self.inner.note(event);
            }

            pub fn owedCount(self: *const Self) u8 {
                return if (self.owed) |owed| owed.copies - owed.sent else 0;
            }

            fn decide(self: *const Self, id: u64, copy: u32) u8 {
                switch (self.config) {
                    .seeded => |cfg| {
                        if (!chance(self.slot, id, copy, cfg.ppm)) return 0;
                        return @intCast(1 + scaleTo(draw(self.slot.seed, id, copy, .amount), cfg.max_copies));
                    },
                    .scripted => |script| return scriptedAction(.copies, script, self.slot, id, copy) orelse 0,
                }
            }

            fn sendOwed(self: *Self, now_ns: u64) SendError!void {
                const owed = if (self.owed) |*pending| pending else return;
                const stride = @as(u32, 1) << @intCast(8 * @as(u32, self.slot.occurrence));
                while (owed.sent < owed.copies) {
                    var packet = owed.packet;
                    packet.copy +%= stride *% (@as(u32, owed.sent) + 1);
                    self.inner.send(now_ns, packet) catch |err| {
                        self.blocked = err;
                        return err;
                    };
                    self.blocked = null;
                    owed.sent += 1;
                }
                self.owed = null;
            }
        };
    }
};

pub fn Trace(comptime ring_capacity: usize) type {
    comptime {
        if (ring_capacity == 0) @compileError("layers.Trace: capacity must be at least 1");
    }
    return struct {
        const Self = @This();

        pub const capacity: usize = ring_capacity;

        events: [ring_capacity]Event = undefined,
        total: u64 = 0,
        digest: u64 = hash.default_seed,
        evicted_digest: u64 = hash.default_seed,
        sees_every_fault: bool = true,

        pub const Iterator = struct {
            trace: *const Self,
            index: u64,

            pub fn next(self: *Iterator) ?Event {
                const event = self.trace.at(self.index) orelse return null;
                self.index += 1;
                return event;
            }
        };

        pub fn record(self: *Self, event: Event) void {
            const cell = &self.events[ringIndex(self.total)];
            if (self.total >= ring_capacity) {
                self.evicted_digest = hash.canonicalHashWithSeed(cell.*, self.evicted_digest);
            }
            cell.* = event;
            self.total += 1;
            self.digest = hash.canonicalHashWithSeed(event, self.digest);
        }

        pub fn firstIndex(self: *const Self) u64 {
            return self.total -| ring_capacity;
        }

        pub fn at(self: *const Self, index: u64) ?Event {
            if (index < self.firstIndex() or index >= self.total) return null;
            return self.events[ringIndex(index)];
        }

        pub fn iterator(self: *const Self) Iterator {
            return .{ .trace = self, .index = self.firstIndex() };
        }

        pub fn writeScript(self: *const Self, out: []Decision) ScriptError![]const Decision {
            if (!self.sees_every_fault) return error.TraceIncomplete;
            if (self.firstIndex() > 0) return error.TraceTruncated;
            var len: usize = 0;
            var events = self.iterator();
            while (events.next()) |event| {
                const decision = event.decision() orelse continue;
                if (len == out.len) return error.ScriptFull;
                out[len] = decision;
                len += 1;
            }
            return out[0..len];
        }

        fn digestBefore(self: *const Self, index: u64) u64 {
            var digest = self.evicted_digest;
            var events = self.iterator();
            while (events.index < index) {
                const event = events.next() orelse break;
                digest = hash.canonicalHashWithSeed(event, digest);
            }
            return digest;
        }

        fn ringIndex(index: u64) usize {
            return @intCast(index % ring_capacity);
        }
    };
}

pub const Difference = struct {
    index: u64,
    left: ?Event = null,
    right: ?Event = null,
    evicted: bool = false,

    pub fn format(self: Difference, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.evicted) {
            return writer.print("traces differ at or before event {d}, which is no longer retained", .{self.index});
        }
        try writer.print("traces differ at event {d}\n  left:  ", .{self.index});
        if (self.left) |event| try event.format(writer) else try writer.writeAll("end of trace");
        try writer.writeAll("\n  right: ");
        if (self.right) |event| try event.format(writer) else try writer.writeAll("end of trace");
    }
};

pub fn firstDifference(left: anytype, right: anytype) ?Difference {
    if (left.total == right.total and left.digest == right.digest) return null;
    const start = @max(left.firstIndex(), right.firstIndex());
    const shared = @min(left.total, right.total);
    if (start > shared) return .{ .index = shared, .evicted = true };
    if (left.digestBefore(start) != right.digestBefore(start)) return .{ .index = start, .evicted = true };
    var index = start;
    while (index < shared) : (index += 1) {
        if (!std.meta.eql(left.at(index), right.at(index))) break;
    }
    return .{ .index = index, .left = left.at(index), .right = right.at(index) };
}

pub fn RecordTrace(comptime capacity: usize) type {
    return struct {
        pub const kind: LayerKind = .record_trace;
        pub const Config = struct {};

        pub fn Wrap(comptime Inner: type) type {
            assertTransport(Inner);
            return struct {
                const Self = @This();

                pub const Message = Inner.Message;
                pub const SendError = Inner.SendError;
                pub const layer_kinds: []const LayerKind = &[_]LayerKind{kind} ++ layerKinds(Inner);
                pub const Ring = Trace(capacity);

                inner: Inner,
                trace: Ring,

                pub fn init(inner: Inner, slot: LayerSlot, config: Config) ConfigError!Self {
                    var self: Self = undefined;
                    self.inner = inner;
                    try self.configure(slot, config);
                    return self;
                }

                fn configure(self: *Self, slot: LayerSlot, config: Config) ConfigError!void {
                    _ = slot;
                    _ = config;
                    self.trace = .{ .sees_every_fault = comptime seesEveryFault(layerKinds(Inner)) };
                }

                pub fn send(self: *Self, now_ns: u64, packet: Packet(Message)) SendError!void {
                    try self.inner.send(now_ns, packet);
                    self.recordPacket(.send, now_ns, packet);
                }

                pub fn poll(self: *Self, now_ns: u64) ?Packet(Message) {
                    const packet = self.inner.poll(now_ns) orelse return null;
                    self.recordPacket(.deliver, now_ns, packet);
                    return packet;
                }

                pub fn nextDeadlineNs(self: *const Self) ?u64 {
                    return self.inner.nextDeadlineNs();
                }

                pub fn stalledError(self: *const Self) ?SendError {
                    return innerStall(&self.inner);
                }

                pub fn note(self: *Self, event: Event) void {
                    self.trace.record(event);
                    self.inner.note(event);
                }

                fn recordPacket(self: *Self, event_kind: EventKind, now_ns: u64, packet: Packet(Message)) void {
                    var event = eventFor(event_kind, .{}, now_ns, packet);
                    event.value_ns = packet.ready_at_ns;
                    event.payload_hash = hash.canonicalHash(packet.payload);
                    self.trace.record(event);
                }
            };
        }
    };
}

fn assertLayer(comptime Layer: anytype) void {
    comptime {
        if (@TypeOf(Layer) != type) {
            @compileError("layers.Stack: every layer must be a type such as layers.Latency or layers.Reorder(8)");
        }
        if (@typeInfo(Layer) != .@"struct" or !@hasDecl(Layer, "kind") or !@hasDecl(Layer, "Config") or !@hasDecl(Layer, "Wrap")) {
            @compileError("layers.Stack: '" ++ @typeName(Layer) ++ "' is not a layer; it must declare kind, Config and Wrap");
        }
    }
}

pub fn Stack(comptime Base: type, comptime layer_list: anytype) type {
    const count = layer_list.len;
    comptime {
        assertTransport(Base);
        for (0..count) |index| assertLayer(layer_list[index]);
    }

    const wrapped: [count + 1]type = comptime blk: {
        var types: [count + 1]type = undefined;
        types[count] = Base;
        var index = count;
        while (index > 0) {
            index -= 1;
            types[index] = layer_list[index].Wrap(types[index + 1]);
        }
        break :blk types;
    };

    const kinds: [count]LayerKind = comptime blk: {
        var out: [count]LayerKind = undefined;
        for (0..count) |index| out[index] = layer_list[index].kind;
        break :blk out;
    };

    const occurrences: [count]u8 = comptime blk: {
        var out: [count]u8 = undefined;
        for (0..count) |index| {
            out[index] = 0;
            for (layerKinds(Base) ++ kinds[0..index]) |other| {
                if (other == kinds[index]) out[index] += 1;
            }
            if (kinds[index] == .duplicate and out[index] >= max_duplicate_layers) {
                @compileError("layers.Stack: at most 4 Duplicate layers are supported, including those in the base transport");
            }
        }
        break :blk out;
    };

    const config_types: [count]type = comptime blk: {
        var types: [count]type = undefined;
        for (0..count) |index| types[index] = layer_list[index].Config;
        break :blk types;
    };

    return struct {
        const Self = @This();

        pub const Message = Base.Message;
        pub const SendError = wrapped[0].SendError;
        pub const Configs = @Tuple(&config_types);
        pub const layer_kinds: []const LayerKind = &kinds ++ layerKinds(Base);

        top: wrapped[0],
        next_id: u64,

        pub fn init(base_transport: Base, root_seed: u64, configs: Configs) ConfigError!Self {
            var self: Self = undefined;
            self.next_id = 0;
            self.base().* = base_transport;
            inline for (0..count) |index| {
                try self.layer(index).configure(.{
                    .seed = layerSeed(root_seed, kinds[index], occurrences[index]),
                    .occurrence = occurrences[index],
                }, configs[index]);
                if (comptime kinds[index] == .record_trace) {
                    self.layer(index).trace.sees_every_fault = comptime seesEveryFault(layer_kinds[index + 1 ..]);
                }
            }
            return self;
        }

        pub fn initScripted(base_transport: Base, script: []const Decision) Self {
            var configs: Configs = undefined;
            inline for (0..count) |index| {
                configs[index] = if (comptime kinds[index] == .record_trace) .{} else .{ .scripted = script };
            }
            return init(base_transport, 0, configs) catch unreachable;
        }

        pub fn submit(self: *Self, now_ns: u64, from: NodeId, to: NodeId, payload: Message) SendError!u64 {
            const id = self.next_id;
            try self.send(now_ns, .{ .id = id, .from = from, .to = to, .ready_at_ns = now_ns, .payload = payload });
            self.next_id += 1;
            return id;
        }

        pub fn send(self: *Self, now_ns: u64, packet: Packet(Message)) SendError!void {
            return self.top.send(now_ns, packet);
        }

        pub fn poll(self: *Self, now_ns: u64) ?Packet(Message) {
            return self.top.poll(now_ns);
        }

        pub fn nextDeadlineNs(self: *const Self) ?u64 {
            return self.top.nextDeadlineNs();
        }

        pub fn stalledError(self: *const Self) ?SendError {
            return innerStall(&self.top);
        }

        pub fn note(self: *Self, event: Event) void {
            self.top.note(event);
        }

        pub fn layer(self: *Self, comptime index: usize) *wrapped[index] {
            return descend(0, index, &self.top);
        }

        pub fn base(self: *Self) *Base {
            return descend(0, count, &self.top);
        }

        pub fn trace(self: *Self) *wrapped[traceIndex()].Ring {
            return &self.layer(comptime traceIndex()).trace;
        }

        fn traceIndex() usize {
            comptime {
                var index = count;
                while (index > 0) {
                    index -= 1;
                    if (kinds[index] == .record_trace) return index;
                }
                @compileError("layers.Stack: trace() needs a RecordTrace layer");
            }
        }

        fn descend(comptime from: usize, comptime to: usize, ptr: *wrapped[from]) *wrapped[to] {
            if (comptime from == to) return ptr;
            return descend(from + 1, to, &ptr.inner);
        }
    };
}

const testing = std.testing;
const schedule = @import("schedule.zig");
const shrink = @import("shrink.zig");
const TestQueue = PacketQueue(u32, 8);

fn testPacket(id: u64, ready_at_ns: u64) Packet(u32) {
    return .{ .id = id, .from = 0, .to = 1, .ready_at_ns = ready_at_ns, .payload = @intCast(id) };
}

fn expectDelivery(net: anytype, now_ns: u64, id: u64, copy: u32) !void {
    const packet = net.poll(now_ns) orelse return error.TestExpectedDelivery;
    try testing.expectEqual(id, packet.id);
    try testing.expectEqual(copy, packet.copy);
}

fn expectIdle(net: anytype) !void {
    try testing.expectEqual(null, net.poll(std.math.maxInt(u64)));
    try testing.expectEqual(null, net.nextDeadlineNs());
}

const Loopback = struct {
    const Self = @This();
    pub const Message = u32;
    pub const SendError = error{LinkDown};

    up: bool = true,
    packet: ?Packet(u32) = null,

    pub fn send(self: *Self, now_ns: u64, packet: Packet(u32)) SendError!void {
        _ = now_ns;
        if (!self.up or self.packet != null) return error.LinkDown;
        self.packet = packet;
    }

    pub fn poll(self: *Self, now_ns: u64) ?Packet(u32) {
        const packet = self.packet orelse return null;
        if (packet.ready_at_ns > now_ns) return null;
        self.packet = null;
        return packet;
    }

    pub fn nextDeadlineNs(self: *const Self) ?u64 {
        return if (self.packet) |packet| packet.ready_at_ns else null;
    }

    pub fn note(self: *Self, event: Event) void {
        _ = self;
        _ = event;
    }
};

const RunStats = struct {
    delivered: u32 = 0,
    refused: u32 = 0,
    out_of_order: u32 = 0,
    last_id: u64 = 0,
    copies_seen: [512]u8 = @splat(0),

    fn drain(self: *RunStats, net: anytype, now_ns: u64) !void {
        while (net.poll(now_ns)) |packet| {
            const digit: u3 = @intCast(packet.copy);
            const bit = @as(u8, 1) << digit;
            const seen = &self.copies_seen[@intCast(packet.id)];
            try testing.expect(seen.* & bit == 0);
            seen.* |= bit;
            if (packet.id < self.last_id) self.out_of_order += 1;
            self.last_id = @max(self.last_id, packet.id);
            self.delivered += 1;
        }
        if (net.nextDeadlineNs()) |next_ns| try testing.expect(next_ns > now_ns);
    }

    fn drive(self: *RunStats, net: anytype, packet_count: u32, payloadFn: anytype) !void {
        var now_ns: u64 = 0;
        for (0..packet_count) |index| {
            now_ns += 1_000;
            try self.drain(net, now_ns);
            while (true) {
                _ = net.submit(now_ns, @intCast(index % 2), @intCast((index + 1) % 2), try payloadFn(index)) catch |err| {
                    try testing.expectEqual(error.QueueFull, err);
                    self.refused += 1;
                    try self.drain(net, now_ns);
                    now_ns = net.nextDeadlineNs() orelse return error.TestStranded;
                    try self.drain(net, now_ns);
                    continue;
                };
                break;
            }
        }
        while (net.nextDeadlineNs()) |next_ns| {
            now_ns = @max(now_ns, next_ns);
            try self.drain(net, now_ns);
        }
    }
};

fn wordPayload(index: usize) !u32 {
    return @intCast(index);
}

fn datagramPayload(index: usize) !Datagram(64) {
    var bytes: [64]u8 = undefined;
    const len = 1 + index % 64;
    for (bytes[0..len], 0..) |*byte, offset| byte.* = @truncate(index *% 31 +% offset);
    return Datagram(64).fromSlice(bytes[0..len]);
}

const lossy_list = .{ Latency, DropPackets, Reorder(8), Duplicate, RecordTrace(1024) };
const LossyNet = Stack(PacketQueue(Datagram(64), 64), lossy_list);
const lossy_configs: LossyNet.Configs = .{
    .{ .seeded = .{ .fixed_ns = 5_000, .jitter_ns = 3_000 } },
    .{ .seeded = .{ .ppm = 100_000 } },
    .{ .seeded = .{ .ppm = 150_000, .max_after_packets = 3, .hold_ns = 20_000 } },
    .{ .seeded = .{ .ppm = 120_000, .max_copies = 2 } },
    .{},
};

test "PacketQueue delivers by ready time then arrival and refuses when full" {
    var queue: PacketQueue(u32, 3) = .{};
    try queue.send(0, testPacket(1, 20));
    try queue.send(0, testPacket(2, 10));
    try queue.send(0, testPacket(3, 20));
    try testing.expectError(error.QueueFull, queue.send(0, testPacket(4, 0)));
    try testing.expectEqual(10, queue.nextDeadlineNs());
    try testing.expectEqual(null, queue.poll(9));
    try expectDelivery(&queue, 10, 2, 0);
    try testing.expectEqual(null, queue.poll(10));
    try expectDelivery(&queue, 20, 1, 0);
    try expectDelivery(&queue, 20, 3, 0);
    try expectIdle(&queue);
}

test "Datagram hashes only its used bytes and rejects oversized input" {
    var left = try Datagram(4).fromSlice("ab");
    const right = try Datagram(4).fromSlice("ab");
    left.buf[3] = 0xff;
    try testing.expectEqual(hash.canonicalHash(right), hash.canonicalHash(left));
    try testing.expectEqualStrings("ab", left.slice());
    try testing.expectError(error.DatagramTooLong, Datagram(4).fromSlice("abcde"));
}

test "Latency adds fixed delay plus bounded jitter and reports overflow without sending" {
    const Net = Latency.Wrap(PacketQueue(u32, 64));
    var net = try Net.init(.{}, .{ .seed = 7 }, .{ .seeded = .{ .fixed_ns = 100, .jitter_ns = 9 } });
    for (0..64) |id| try net.send(50, testPacket(id, 50));
    var low: u64 = std.math.maxInt(u64);
    var high: u64 = 0;
    while (net.poll(1_000)) |packet| {
        low = @min(low, packet.ready_at_ns);
        high = @max(high, packet.ready_at_ns);
    }
    try testing.expectEqual(150, low);
    try testing.expectEqual(159, high);

    try testing.expectError(error.ClockOverflow, net.send(std.math.maxInt(u64) - 50, testPacket(1, 0)));
    try expectIdle(&net);
}

test "DropPackets drops the configured share and nothing at zero" {
    const Net = DropPackets.Wrap(PacketQueue(u32, 1));
    for ([_]struct { ppm: u32, low: u32, high: u32 }{
        .{ .ppm = 0, .low = 0, .high = 0 },
        .{ .ppm = 250_000, .low = 900, .high = 1_100 },
        .{ .ppm = ppm_scale, .low = 4_000, .high = 4_000 },
    }) |case| {
        var net = try Net.init(.{}, .{ .seed = 11 }, .{ .seeded = .{ .ppm = case.ppm } });
        var dropped: u32 = 0;
        for (0..4_000) |id| {
            try net.send(0, testPacket(id, 0));
            if (net.poll(0) == null) dropped += 1;
        }
        try testing.expect(dropped >= case.low and dropped <= case.high);
    }
    try testing.expectError(error.InvalidConfig, Net.init(.{}, .{}, .{ .seeded = .{ .ppm = ppm_scale + 1 } }));
}

test "Reorder delivers a held packet after the packets that overtook it" {
    const script = [_]Decision{.{ .id = 1, .action = .{ .hold = .{ .after_packets = 2, .hold_ns = 1_000 } } }};
    var net = try Reorder(4).Wrap(TestQueue).init(.{}, .{}, .{ .scripted = &script });
    try net.send(0, testPacket(1, 10));
    try net.send(0, testPacket(2, 40));
    try testing.expectEqual(1, net.heldCount());
    try net.send(0, testPacket(3, 30));
    try testing.expectEqual(0, net.heldCount());
    try expectDelivery(&net, 40, 3, 0);
    try expectDelivery(&net, 40, 2, 0);
    try expectDelivery(&net, 40, 1, 0);
    try expectIdle(&net);
}

test "Reorder reports the hold deadline so a held packet is never stranded" {
    const script = [_]Decision{
        .{ .id = 1, .action = .{ .hold = .{ .after_packets = 5, .hold_ns = 700 } } },
        .{ .id = 2, .action = .{ .hold = .{ .hold_ns = 300 } } },
    };
    var net = try Reorder(2).Wrap(TestQueue).init(.{}, .{}, .{ .scripted = &script });
    try net.send(100, testPacket(1, 100));
    try net.send(100, testPacket(2, 100));
    try testing.expectEqual(400, net.nextDeadlineNs());
    try testing.expectEqual(null, net.poll(399));
    try expectDelivery(&net, 400, 2, 0);
    try testing.expectEqual(800, net.nextDeadlineNs());
    try expectDelivery(&net, 800, 1, 0);
    try expectIdle(&net);
}

test "Reorder keeps a due packet when the inner queue is full and releases it once" {
    const script = [_]Decision{.{ .id = 1, .action = .{ .hold = .{ .after_packets = 1, .hold_ns = 5 } } }};
    var net = try Reorder(1).Wrap(PacketQueue(u32, 1)).init(.{}, .{}, .{ .scripted = &script });
    try net.send(0, testPacket(1, 0));
    try testing.expectError(error.QueueFull, net.send(0, testPacket(1, 0)));
    try net.send(0, testPacket(2, 50));
    try testing.expectEqual(1, net.heldCount());
    try testing.expectError(error.QueueFull, net.send(0, testPacket(3, 0)));
    try testing.expectEqual(null, net.stalledError());
    try testing.expectEqual(null, net.poll(10));
    try testing.expectEqual(50, net.nextDeadlineNs());
    try expectDelivery(&net, 50, 2, 0);
    try testing.expectEqual(0, net.heldCount());
    try testing.expectError(error.QueueFull, net.send(50, testPacket(3, 50)));
    try expectDelivery(&net, 50, 1, 0);
    try net.send(50, testPacket(3, 50));
    try expectDelivery(&net, 50, 3, 0);
    try expectIdle(&net);
}

test "Reorder rejects a hold time of zero because nothing could overtake the packet" {
    const Net = Reorder(1).Wrap(TestQueue);
    try testing.expectError(error.InvalidConfig, Net.init(.{}, .{}, .{ .seeded = .{ .ppm = 1, .max_after_packets = 3 } }));
    _ = try Net.init(.{}, .{}, .{ .seeded = .{ .ppm = 0, .max_after_packets = 3 } });
    _ = try Net.init(.{}, .{}, .{ .seeded = .{ .ppm = 1, .hold_ns = 1 } });
}

test "Reorder releases at the logical time however late it is polled" {
    const script = [_]Decision{
        .{ .id = 0, .action = .{ .hold = .{ .after_packets = 1, .hold_ns = 10 } } },
        .{ .id = 1, .action = .{ .hold = .{ .hold_ns = 5 } } },
        .{ .id = 2, .action = .{ .hold = .{ .hold_ns = 8 } } },
    };
    for ([_][]const u64{ &.{ 5, 8, 10 }, &.{9}, &.{10}, &.{1_000} }) |poll_times| {
        var net = Stack(TestQueue, .{ Reorder(3), RecordTrace(32) }).initScripted(.{}, &script);
        for (0..3) |_| _ = try net.submit(0, 0, 1, 0);
        var order: [3]u64 = undefined;
        var len: usize = 0;
        for (poll_times) |now_ns| {
            while (net.poll(now_ns)) |packet| : (len += 1) order[len] = packet.id;
        }
        try testing.expectEqualSlices(u64, &.{ 1, 0, 2 }, order[0..len]);
        var releases: [3]u64 = undefined;
        len = 0;
        var events = net.trace().iterator();
        while (events.next()) |event| {
            if (event.kind != .release) continue;
            releases[len] = event.at_ns;
            len += 1;
        }
        try testing.expectEqualSlices(u64, &.{ 5, 5, 8 }, releases[0..len]);
    }
}

test "delivery order and ready times do not depend on how often the stack is polled" {
    const packet_count = 128;
    const Net = Stack(PacketQueue(u32, packet_count), .{ Reorder(packet_count), Latency });
    const Delivery = struct { id: u64, ready_at_ns: u64 };
    const Run = struct {
        fn collect(seed: u64, at_deadlines: bool, out: *[packet_count]Delivery) !void {
            var net = try Net.init(.{}, seed, .{
                .{ .seeded = .{ .ppm = 400_000, .max_after_packets = 4, .hold_ns = 750 } },
                .{ .seeded = .{ .fixed_ns = 30, .jitter_ns = 400 } },
            });
            var len: usize = 0;
            for (0..packet_count) |index| {
                const now_ns = @as(u64, index) * 100;
                if (at_deadlines) {
                    while (net.nextDeadlineNs()) |next_ns| {
                        if (next_ns > now_ns) break;
                        drain(&net, next_ns, out, &len);
                    }
                } else if (index % 16 == 15) drain(&net, now_ns, out, &len);
                _ = try net.submit(now_ns, 0, 1, 0);
            }
            if (at_deadlines) {
                while (net.nextDeadlineNs()) |next_ns| drain(&net, next_ns, out, &len);
            }
            drain(&net, 1_000_000, out, &len);
            try testing.expectEqual(packet_count, len);
        }

        fn drain(net: *Net, now_ns: u64, out: *[packet_count]Delivery, len: *usize) void {
            while (net.poll(now_ns)) |packet| : (len.* += 1) {
                out[len.*] = .{ .id = packet.id, .ready_at_ns = packet.ready_at_ns };
            }
        }
    };
    for (0..32) |seed| {
        var often: [packet_count]Delivery = undefined;
        var rarely: [packet_count]Delivery = undefined;
        try Run.collect(seed, true, &often);
        try Run.collect(seed, false, &rarely);
        try testing.expectEqualSlices(Delivery, &often, &rarely);
    }
}

test "a held packet that the transport refuses is kept without a deadline until the link returns" {
    const script = [_]Decision{.{ .id = 0, .action = .{ .hold = .{ .hold_ns = 5 } } }};
    var net = Stack(Loopback, .{ Latency, Reorder(2), DropPackets, RecordTrace(16) }).initScripted(.{}, &script);
    _ = try net.submit(0, 0, 1, 77);
    try testing.expectEqual(5, net.nextDeadlineNs());
    net.base().up = false;
    try testing.expectEqual(null, net.poll(5));
    try testing.expectEqual(null, net.nextDeadlineNs());
    try testing.expectEqual(error.LinkDown, net.stalledError().?);
    try testing.expectError(error.LinkDown, net.submit(6, 0, 1, 78));
    try testing.expectEqual(1, net.layer(1).heldCount());

    net.base().up = true;
    try testing.expectEqual(77, net.poll(20).?.payload);
    try testing.expectEqual(null, net.stalledError());
    try expectIdle(&net);
}

test "an owed copy that the transport refuses is kept without a deadline until the link returns" {
    const script = [_]Decision{.{ .id = 0, .action = .{ .copies = 1 } }};
    var net = Stack(Loopback, .{ Duplicate, RecordTrace(16) }).initScripted(.{}, &script);
    _ = try net.submit(3, 0, 1, 77);
    try testing.expectEqual(3, net.nextDeadlineNs());
    net.base().up = false;
    try expectDelivery(&net, 3, 0, 0);
    try testing.expectEqual(null, net.nextDeadlineNs());
    try testing.expectEqual(error.LinkDown, net.stalledError().?);
    try testing.expectEqual(1, net.layer(0).owedCount());

    net.base().up = true;
    try expectDelivery(&net, 9, 0, 1);
    try testing.expectEqual(null, net.stalledError());
    try expectIdle(&net);
}

test "a held packet and an owed copy go out when a poll only clears the refusal" {
    const Gate = struct {
        const Self = @This();
        pub const Message = u32;
        pub const SendError = error{QueueFull};

        credits: u32,
        reopen_ns: ?u64 = 10,
        empty_polls_to_reopen: ?u32 = null,
        queue: TestQueue = .{},

        pub fn send(self: *Self, now_ns: u64, packet: Packet(u32)) SendError!void {
            if (self.credits == 0) return error.QueueFull;
            self.credits -= 1;
            try self.queue.send(now_ns, packet);
        }

        pub fn poll(self: *Self, now_ns: u64) ?Packet(u32) {
            if (self.credits == 0 and self.reopen_ns != null and now_ns >= self.reopen_ns.?) {
                self.credits = 8;
                return null;
            }
            if (self.queue.len == 0) {
                if (self.empty_polls_to_reopen) |*left| {
                    left.* -|= 1;
                    if (left.* == 0) self.credits = 8;
                }
            }
            return self.queue.poll(now_ns);
        }

        pub fn nextDeadlineNs(self: *const Self) ?u64 {
            const queue_ns = self.queue.nextDeadlineNs();
            if (self.credits > 0) return queue_ns;
            const reopen_ns = self.reopen_ns orelse return queue_ns;
            return @min(reopen_ns, queue_ns orelse reopen_ns);
        }

        pub fn note(self: *Self, event: Event) void {
            self.queue.note(event);
        }
    };
    const script = [_]Decision{
        .{ .id = 0, .action = .{ .hold = .{ .hold_ns = 5 } } },
        .{ .id = 0, .action = .{ .copies = 1 } },
    };
    var held = Stack(Gate, .{Reorder(1)}).initScripted(.{ .credits = 0 }, &script);
    _ = try held.submit(0, 0, 1, 0);
    try testing.expectEqual(5, held.nextDeadlineNs());
    try testing.expectEqual(null, held.poll(5));
    try testing.expectEqual(10, held.nextDeadlineNs());
    try expectDelivery(&held, 10, 0, 0);
    try expectIdle(&held);

    var owed = Stack(Gate, .{Duplicate}).initScripted(.{ .credits = 1 }, &script);
    _ = try owed.submit(0, 0, 1, 0);
    try expectDelivery(&owed, 0, 0, 0);
    try testing.expectEqual(10, owed.nextDeadlineNs());
    try testing.expectEqual(null, owed.stalledError());
    try expectDelivery(&owed, 10, 0, 1);
    try expectIdle(&owed);

    held = @TypeOf(held).initScripted(.{ .credits = 0, .reopen_ns = null }, &script);
    _ = try held.submit(0, 0, 1, 0);
    try testing.expectEqual(null, held.poll(5));
    try testing.expectEqual(null, held.nextDeadlineNs());
    try testing.expectEqual(error.QueueFull, held.stalledError().?);
    held.base().credits = 1;
    try expectDelivery(&held, 7, 0, 0);
    try testing.expectEqual(null, held.stalledError());

    owed = @TypeOf(owed).initScripted(.{ .credits = 1, .reopen_ns = null }, &script);
    _ = try owed.submit(0, 0, 1, 0);
    try expectDelivery(&owed, 0, 0, 0);
    try testing.expectEqual(null, owed.nextDeadlineNs());
    try testing.expectEqual(error.QueueFull, owed.stalledError().?);
    owed.base().credits = 1;
    try expectDelivery(&owed, 7, 0, 1);
    try testing.expectEqual(null, owed.stalledError());

    held = @TypeOf(held).initScripted(.{ .credits = 0, .reopen_ns = null, .empty_polls_to_reopen = 2 }, &script);
    _ = try held.submit(0, 0, 1, 0);
    try testing.expectEqual(null, held.poll(5));
    try testing.expectEqual(null, held.stalledError());
    try testing.expectEqual(5, held.nextDeadlineNs());
    try expectDelivery(&held, 5, 0, 0);

    owed = @TypeOf(owed).initScripted(.{ .credits = 1, .reopen_ns = null, .empty_polls_to_reopen = 2 }, &script);
    _ = try owed.submit(0, 0, 1, 0);
    try expectDelivery(&owed, 0, 0, 0);
    try testing.expectEqual(error.QueueFull, owed.stalledError().?);
    try testing.expectEqual(null, owed.poll(0));
    try testing.expectEqual(null, owed.stalledError());
    try testing.expectEqual(0, owed.nextDeadlineNs());
    try expectDelivery(&owed, 0, 0, 1);
}

test "a deadline loop ends when a held packet can only overflow the clock" {
    var net = try Stack(TestQueue, .{ Reorder(1), Latency }).init(.{}, 1, .{
        .{ .seeded = .{ .ppm = ppm_scale, .hold_ns = 1 } },
        .{ .seeded = .{ .fixed_ns = std.math.maxInt(u64) } },
    });
    _ = try net.submit(0, 0, 1, 0);
    var polls: u32 = 0;
    while (net.nextDeadlineNs()) |now_ns| : (polls += 1) {
        try testing.expect(polls < 4);
        try testing.expectEqual(null, net.poll(now_ns));
    }
    try testing.expectEqual(1, polls);
    try testing.expectEqual(error.ClockOverflow, net.stalledError().?);
    try testing.expectError(error.ClockOverflow, net.submit(1, 0, 1, 0));
}

test "Duplicate owes copies that hit a full queue and never resends the original" {
    const script = [_]Decision{.{ .id = 1, .action = .{ .copies = 2 } }};
    var net = try Duplicate.Wrap(PacketQueue(u32, 2)).init(.{}, .{}, .{ .scripted = &script });
    try net.send(0, testPacket(1, 0));
    try testing.expectEqual(1, net.owedCount());
    try testing.expectEqual(null, net.stalledError());
    try testing.expectError(error.QueueFull, net.send(0, testPacket(2, 0)));
    try testing.expectError(error.QueueFull, net.send(0, testPacket(2, 0)));
    try expectDelivery(&net, 0, 1, 0);
    try testing.expectEqual(0, net.owedCount());
    try expectDelivery(&net, 0, 1, 1);
    try net.send(0, testPacket(2, 0));
    try expectDelivery(&net, 0, 1, 2);
    try expectDelivery(&net, 0, 2, 0);
    try expectIdle(&net);
}

test "stacked Duplicate layers give every copy a distinct number" {
    const script = [_]Decision{
        .{ .id = 0, .action = .{ .copies = 1 } },
        .{ .id = 0, .copy = 0, .occurrence = 1, .action = .{ .copies = 1 } },
        .{ .id = 0, .copy = 1, .occurrence = 1, .action = .{ .copies = 1 } },
    };
    var net = Stack(TestQueue, .{ Duplicate, Duplicate }).initScripted(.{}, &script);
    _ = try net.submit(0, 0, 1, 9);
    for ([_]u32{ 0, 256, 1, 257 }) |copy| try expectDelivery(&net, 0, 0, copy);
    try expectIdle(&net);
}

test "nested stacks draw separate faults, number copies apart and replay from one script" {
    const Inner = Stack(PacketQueue(u32, 16), .{ Duplicate, DropPackets, RecordTrace(1024) });
    const Outer = Stack(Inner, .{ Duplicate, DropPackets });
    const Run = struct {
        fn collect(net: *Outer) ![64]u32 {
            var copies: [64]u32 = @splat(0);
            for (&copies, 0..) |*seen, index| {
                _ = try net.submit(index, 0, 1, 0);
                while (net.poll(index)) |packet| {
                    const place: u5 = switch (packet.copy) {
                        0 => 0,
                        1 => 1,
                        256 => 2,
                        257 => 3,
                        else => return error.TestUnexpectedCopy,
                    };
                    const bit = @as(u32, 1) << place;
                    try testing.expect(seen.* & bit == 0);
                    seen.* |= bit;
                }
            }
            return copies;
        }
    };
    const duplicate: Duplicate.Config = .{ .seeded = .{ .ppm = 600_000 } };
    const drop: DropPackets.Config = .{ .seeded = .{ .ppm = 200_000 } };
    var net = try Outer.init(try Inner.init(.{}, 7, .{ duplicate, drop, .{} }), 7, .{ duplicate, drop });
    const copies = try Run.collect(&net);
    var combined: u32 = 0;
    for (copies) |seen| combined |= seen;
    try testing.expectEqual(0b1111, combined);
    try testing.expect(net.layer(0).slot.seed != net.base().layer(0).slot.seed);
    try testing.expect(net.layer(1).slot.seed != net.base().layer(1).slot.seed);

    var buffer: [512]Decision = undefined;
    const script = try net.base().trace().writeScript(&buffer);
    for (script, 0..) |decision, index| {
        for (script[0..index]) |earlier| try testing.expect(!std.meta.eql(earlier.identity(), decision.identity()));
    }
    var replayed = Outer.initScripted(Inner.initScripted(.{}, script), script);
    try testing.expectEqual(copies, try Run.collect(&replayed));
    try testing.expectEqual(null, firstDifference(net.base().trace(), replayed.base().trace()));
}

test "a trace refuses to write a script when a fault layer sits below its recorder" {
    const drop: DropPackets.Config = .{ .seeded = .{ .ppm = ppm_scale } };
    var buffer: [4]Decision = undefined;

    var above = try Stack(TestQueue, .{ RecordTrace(8), DropPackets }).init(.{}, 1, .{ .{}, drop });
    _ = try above.submit(0, 0, 1, 0);
    try testing.expectError(error.TraceIncomplete, above.trace().writeScript(&buffer));

    const Both = Stack(TestQueue, .{ RecordTrace(8), DropPackets, RecordTrace(16) });
    var both = try Both.init(.{}, 1, .{ .{}, drop, .{} });
    _ = try both.submit(0, 0, 1, 0);
    try testing.expectError(error.TraceIncomplete, both.layer(0).trace.writeScript(&buffer));
    const script = try both.trace().writeScript(&buffer);
    try testing.expectEqualSlices(Decision, &.{.{ .id = 0, .action = .drop }}, script);
    var replayed = Both.initScripted(.{}, script);
    _ = try replayed.submit(0, 0, 1, 0);
    try expectIdle(&replayed);

    var nested = try Stack(Both, .{RecordTrace(8)}).init(both, 1, .{.{}});
    try testing.expectError(error.TraceIncomplete, nested.trace().writeScript(&buffer));
    try testing.expectEqual(1, (try nested.base().trace().writeScript(&buffer)).len);

    const Direct = RecordTrace(8).Wrap(DropPackets.Wrap(TestQueue));
    var direct = try Direct.init(try DropPackets.Wrap(TestQueue).init(.{}, .{}, drop), .{}, .{});
    try testing.expectError(error.TraceIncomplete, direct.trace.writeScript(&buffer));
}

test "Trace keeps a full digest across eviction and finds the first difference" {
    var small: Trace(4) = .{};
    var large: Trace(16) = .{};
    var other: Trace(16) = .{};
    for (0..10) |index| {
        var event = eventFor(.send, .{}, index, testPacket(index, 0));
        small.record(event);
        large.record(event);
        if (index == 7) event.value_ns = 1;
        other.record(event);
    }
    try testing.expectEqual(10, small.total);
    try testing.expectEqual(large.digest, small.digest);
    try testing.expectEqual(null, firstDifference(&small, &large));
    var events = small.iterator();
    for (6..10) |id| try testing.expectEqual(id, events.next().?.id);
    try testing.expectEqual(null, events.next());

    const found = firstDifference(&large, &other).?;
    try testing.expectEqual(7, found.index);
    try testing.expectEqual(0, found.left.?.value_ns);
    try testing.expectEqual(1, found.right.?.value_ns);
    var text: [512]u8 = undefined;
    const summary = try std.fmt.bufPrint(&text, "{f}", .{found});
    try testing.expect(std.mem.startsWith(u8, summary, "traces differ at event 7\n  left:  send id=7"));

    for (10..14) |index| {
        const event = eventFor(.send, .{}, index, testPacket(index, 0));
        small.record(event);
        other.record(event);
    }
    try testing.expect(firstDifference(&small, &other).?.evicted);
    var script: [1]Decision = undefined;
    try testing.expectError(error.TraceTruncated, small.writeScript(&script));
}

test "zero-probability layers pass every packet through unchanged" {
    const list = .{ Latency, DropPackets, Reorder(1), Duplicate, RecordTrace(512) };
    var faulty = try Stack(TestQueue, list).init(.{}, 99, .{
        .{ .seeded = .{} }, .{ .seeded = .{} }, .{ .seeded = .{} }, .{ .seeded = .{} }, .{},
    });
    var plain = try Stack(TestQueue, .{RecordTrace(512)}).init(.{}, 1, .{.{}});
    var faulty_stats: RunStats = .{};
    var plain_stats: RunStats = .{};
    try faulty_stats.drive(&faulty, 200, wordPayload);
    try plain_stats.drive(&plain, 200, wordPayload);
    try testing.expectEqual(200, faulty_stats.delivered);
    try testing.expectEqual(null, firstDifference(faulty.trace(), plain.trace()));
}

test "backpressure neither loses nor repeats packets in a full stack" {
    const Net = Stack(PacketQueue(u32, 3), .{ Latency, DropPackets, Reorder(2), Duplicate, RecordTrace(4096) });
    var refused: u32 = 0;
    for (0..64) |seed| {
        var net = try Net.init(.{}, seed, .{
            .{ .seeded = .{ .fixed_ns = 2_000, .jitter_ns = 6_000 } },
            .{ .seeded = .{ .ppm = 100_000 } },
            .{ .seeded = .{ .ppm = 300_000, .max_after_packets = 4, .hold_ns = 9_000 } },
            .{ .seeded = .{ .ppm = 300_000, .max_copies = 3 } },
            .{},
        });
        var stats: RunStats = .{};
        try stats.drive(&net, 128, wordPayload);
        refused += stats.refused;

        var expected: [128]u8 = @splat(1);
        var events = net.trace().iterator();
        while (events.next()) |event| switch (event.kind) {
            .drop => expected[@intCast(event.id)] = 0,
            .duplicate => expected[@intCast(event.id)] = @intCast((@as(u32, 2) << @intCast(event.count)) - 1),
            else => {},
        };
        try testing.expectEqualSlices(u8, &expected, stats.copies_seen[0..128]);
    }
    try testing.expect(refused > 0);
}

test "a refused send leaves no trace and reuses its packet id" {
    var net = try Stack(PacketQueue(u32, 1), .{ Latency, RecordTrace(8) }).init(.{}, 3, .{
        .{ .seeded = .{ .fixed_ns = 10 } }, .{},
    });
    try testing.expectEqual(0, try net.submit(0, 0, 1, 5));
    const digest = net.trace().digest;
    try testing.expectError(error.QueueFull, net.submit(0, 0, 1, 6));
    try testing.expectEqual(digest, net.trace().digest);
    try expectDelivery(&net, 10, 0, 0);
    try testing.expectEqual(1, try net.submit(10, 0, 1, 6));
}

test "adding or removing other layers leaves each layer's decisions unchanged" {
    const Drops = struct {
        fn collect(net: anytype, out: *[256]bool) !void {
            for (out, 0..) |*dropped, index| {
                _ = try net.submit(index, 0, 1, 0);
                dropped.* = net.poll(std.math.maxInt(u64)) == null;
                while (net.poll(std.math.maxInt(u64))) |_| {}
            }
        }
    };
    const drop: DropPackets.Config = .{ .seeded = .{ .ppm = 300_000 } };
    var alone = try Stack(TestQueue, .{DropPackets}).init(.{}, 42, .{drop});
    var stacked = try Stack(TestQueue, .{ RecordTrace(4), Latency, Duplicate, DropPackets, RecordTrace(4) }).init(.{}, 42, .{
        .{}, .{ .seeded = .{ .jitter_ns = 50 } }, .{ .seeded = .{} }, drop, .{},
    });
    var twice = try Stack(TestQueue, .{ DropPackets, DropPackets }).init(.{}, 42, .{ .{ .seeded = .{} }, drop });
    var expected: [256]bool = undefined;
    var actual: [256]bool = undefined;
    try Drops.collect(&alone, &expected);
    try Drops.collect(&stacked, &actual);
    try testing.expectEqualSlices(bool, &expected, &actual);
    try Drops.collect(&twice, &actual);
    try testing.expect(!std.mem.eql(bool, &expected, &actual));
}

test "a script written from a seeded trace reproduces the same trace" {
    var seeded = try LossyNet.init(.{}, 0x5eed, lossy_configs);
    var seeded_stats: RunStats = .{};
    try seeded_stats.drive(&seeded, 200, datagramPayload);

    var buffer: [512]Decision = undefined;
    const script = try seeded.trace().writeScript(&buffer);
    var tags: [4]u32 = @splat(0);
    for (script) |decision| tags[@backingInt(decision.action)] += 1;
    for (tags) |tag_count| try testing.expect(tag_count > 0);

    var scripted = LossyNet.initScripted(.{}, script);
    var scripted_stats: RunStats = .{};
    try scripted_stats.drive(&scripted, 200, datagramPayload);
    try testing.expectEqual(null, firstDifference(seeded.trace(), scripted.trace()));

    var reduced = LossyNet.initScripted(.{}, script[0 .. script.len - 1]);
    var reduced_stats: RunStats = .{};
    try reduced_stats.drive(&reduced, 200, datagramPayload);
    try testing.expect(firstDifference(seeded.trace(), reduced.trace()) != null);
}

test "the full lossy stack matches its golden trace digest on every platform" {
    var net = try LossyNet.init(.{}, 0x51_4e_45_42_41_52, lossy_configs);
    var stats: RunStats = .{};
    try stats.drive(&net, 200, datagramPayload);
    try testing.expect(stats.out_of_order > 0);
    try testing.expect(stats.delivered != 200);
    try testing.expectEqual(703, net.trace().total);
    try testing.expectEqual(0x1f67_0f79_674e_7ff6, net.trace().digest);
}

const StaleReceiver = struct {
    const packet_count = 64;
    const stale: shrink.FailureSignature = .{
        .failure_kind = .invariant_violation,
        .origin = .sut,
        .failed_invariant_id = "receiver_never_goes_back",
    };

    received: [packet_count]bool = @splat(false),
    newest: u64 = 0,
    recovering: bool = false,
    went_back: bool = false,

    fn accept(self: *StaleReceiver, id: u64) void {
        self.received[@intCast(id)] = true;
        if (id < self.newest) {
            self.went_back = self.went_back or self.recovering;
            return;
        }
        self.newest = id;
        var missing: u32 = 0;
        for (self.received[0..@intCast(id)]) |seen| missing += @intFromBool(!seen);
        if (missing >= 2) self.recovering = true;
    }

    fn drive(net: *LossyNet) error{QueueFull}!?shrink.FailureSignature {
        var receiver: StaleReceiver = .{};
        for (0..packet_count) |index| {
            const now_ns: u64 = @as(u64, index) * 1_000;
            _ = net.submit(now_ns, 0, 1, .{}) catch return error.QueueFull;
            while (net.poll(now_ns)) |packet| receiver.accept(packet.id);
        }
        while (net.nextDeadlineNs()) |now_ns| {
            while (net.poll(now_ns)) |packet| receiver.accept(packet.id);
        }
        return if (receiver.went_back) stale else null;
    }

    fn run(_: void, _: u64, script: []const Decision) error{QueueFull}!?shrink.FailureSignature {
        var net = LossyNet.initScripted(.{}, script);
        return drive(&net);
    }
};

test "a failing seeded stack shrinks to a one-minimal script that replays from its descriptor" {
    const seed: u64 = 1;
    var net = try LossyNet.init(.{}, seed, lossy_configs);
    try testing.expect((try StaleReceiver.drive(&net)).?.eql(StaleReceiver.stale));
    var buffer: [256]Decision = undefined;
    const script = try net.trace().writeScript(&buffer);
    try testing.expect(script.len > 64);

    var result = try schedule.minimize(Decision, testing.allocator, seed, script, .{}, {}, StaleReceiver.run);
    defer result.deinit(testing.allocator);
    try testing.expect(result.is_minimal);
    try testing.expect(result.events.len >= 2 and result.events.len <= 3);
    for (0..result.events.len) |skip| {
        var rest: [2]Decision = undefined;
        @memcpy(rest[0..skip], result.events[0..skip]);
        @memcpy(rest[skip .. result.events.len - 1], result.events[skip + 1 ..]);
        try testing.expectEqual(null, try StaleReceiver.run({}, seed, rest[0 .. result.events.len - 1]));
    }

    var replayed = try schedule.replay(Decision, testing.allocator, result.descriptor, {}, StaleReceiver.run);
    defer replayed.deinit(testing.allocator);
    try testing.expectEqual(.reproduced, replayed.verdict);
}

test "a caller-owned transport and a nested stack both work as a base" {
    const Inner = Stack(Loopback, .{ Latency, RecordTrace(8) });
    const inner = try Inner.init(.{}, 1, .{ .{ .seeded = .{ .fixed_ns = 5 } }, .{} });
    var net = try Stack(Inner, .{Latency}).init(inner, 1, .{.{ .seeded = .{ .fixed_ns = 20 } }});
    _ = try net.submit(100, 0, 1, 77);
    try testing.expectEqual(125, net.nextDeadlineNs());
    try testing.expectEqual(77, net.poll(125).?.payload);
    try testing.expectEqual(4, net.base().trace().total);
    net.base().base().up = false;
    try testing.expectError(error.LinkDown, net.submit(125, 0, 1, 78));

    try testing.expectEqual(null, comptime transportProblem(Loopback));
    try testing.expect(std.mem.endsWith(u8, comptime transportProblem(u32).?, "must be a struct"));
    const NoPoll = struct {
        pub const Message = u32;
        pub const SendError = error{};
        pub fn send(_: *@This(), _: u64, _: Packet(u32)) SendError!void {}
    };
    try testing.expect(std.mem.indexOf(u8, comptime transportProblem(NoPoll).?, "pub fn poll") != null);
}
