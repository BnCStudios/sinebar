const std = @import("std");
const trace = @import("trace.zig");
const sbpp_wire = @import("sbpp_wire.zig");

pub const max_inline_path_len: usize = 64;
pub const max_tracked_applied_ops: usize = 64;

pub const CrashOpKind = enum(u8) {
    write = 0,
    truncate = 1,
    rename = 2,
    unlink = 3,
    create = 4,
    fsync = 5,
    dir_fsync = 6,
    metadata = 7,
    fsync_failed = 8,
    dir_fsync_failed = 9,

    pub fn isBarrier(self: CrashOpKind) bool {
        return switch (self) {
            .fsync, .dir_fsync, .fsync_failed, .dir_fsync_failed => true,
            .write, .truncate, .rename, .unlink, .create, .metadata => false,
        };
    }
};

pub const CrashOp = struct {
    seq: u64 = 0,
    epoch: u32 = 0,
    kind: CrashOpKind,
    target_id: u64 = 0,
    secondary_target_id: u64 = 0,
    offset: u64 = 0,
    length: u64 = 0,
    payload_offset: u32 = 0,
    payload_len: u32 = 0,
    path_len: u8 = 0,
    path_buf: [max_inline_path_len]u8 = @splat(0),
    secondary_path_len: u8 = 0,
    secondary_path_buf: [max_inline_path_len]u8 = @splat(0),
    path_truncated: bool = false,
    follow_symlinks: bool = false,
    is_directory: bool = false,
    payload_truncated: bool = false,
    timestamp_mono_ns: u64 = 0,
    tag: u32 = 0,

    pub fn path(self: *const CrashOp) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    pub fn secondaryPath(self: *const CrashOp) []const u8 {
        return self.secondary_path_buf[0..self.secondary_path_len];
    }

    pub fn setPath(self: *CrashOp, value: []const u8) void {
        const copy_len = @min(value.len, max_inline_path_len);
        if (copy_len > 0) {
            @memcpy(self.path_buf[0..copy_len], value[0..copy_len]);
        }
        self.path_len = @intCast(copy_len);
        if (value.len > max_inline_path_len) {
            self.path_truncated = true;
        }
    }

    pub fn setSecondaryPath(self: *CrashOp, value: []const u8) void {
        const copy_len = @min(value.len, max_inline_path_len);
        if (copy_len > 0) {
            @memcpy(self.secondary_path_buf[0..copy_len], value[0..copy_len]);
        }
        self.secondary_path_len = @intCast(copy_len);
        if (value.len > max_inline_path_len) {
            self.path_truncated = true;
        }
    }
};

pub const CrashLog = struct {
    ops_buf: []CrashOp,
    ops_len: usize = 0,
    payload_buf: []u8,
    payload_len: usize = 0,
    owns_buffers: bool = false,
    next_seq: u64 = 0,
    current_epoch: u32 = 0,
    dropped_ops: u64 = 0,
    payload_bytes_truncated: u64 = 0,
    paths_truncated: u64 = 0,
    unsupported_ops: u64 = 0,

    pub const RecordError = error{LogFull};

    pub fn initBuffer(ops_buf: []CrashOp, payload_buf: []u8) CrashLog {
        return .{
            .ops_buf = ops_buf,
            .payload_buf = payload_buf,
            .owns_buffers = false,
        };
    }

    pub fn initCapacity(
        allocator: std.mem.Allocator,
        max_ops: usize,
        max_payload_bytes: usize,
    ) std.mem.Allocator.Error!CrashLog {
        const ops_buf = try allocator.alloc(CrashOp, max_ops);
        errdefer allocator.free(ops_buf);
        const payload_buf = try allocator.alloc(u8, max_payload_bytes);
        return .{
            .ops_buf = ops_buf,
            .payload_buf = payload_buf,
            .owns_buffers = true,
        };
    }

    pub fn deinit(self: *CrashLog, allocator: std.mem.Allocator) void {
        if (self.owns_buffers) {
            allocator.free(self.payload_buf);
            allocator.free(self.ops_buf);
        }
        self.* = .{
            .ops_buf = &.{},
            .payload_buf = &.{},
        };
    }

    pub fn reset(self: *CrashLog) void {
        self.ops_len = 0;
        self.payload_len = 0;
        self.next_seq = 0;
        self.current_epoch = 0;
        self.dropped_ops = 0;
        self.payload_bytes_truncated = 0;
        self.paths_truncated = 0;
        self.unsupported_ops = 0;
    }

    pub fn recordUnsupportedOp(self: *CrashLog) void {
        self.unsupported_ops +|= 1;
    }

    pub fn isComplete(self: *const CrashLog) bool {
        if (self.dropped_ops > 0 or
            self.payload_bytes_truncated > 0 or
            self.paths_truncated > 0 or
            self.unsupported_ops > 0)
        {
            return false;
        }
        for (self.items()) |op| {
            if (op.payload_truncated or op.path_truncated) return false;
        }
        return true;
    }

    pub fn len(self: *const CrashLog) usize {
        return self.ops_len;
    }

    pub fn capacity(self: *const CrashLog) usize {
        return self.ops_buf.len;
    }

    pub fn items(self: *const CrashLog) []const CrashOp {
        return self.ops_buf[0..self.ops_len];
    }

    pub fn payloadOf(self: *const CrashLog, op: CrashOp) []const u8 {
        const start: usize = @intCast(op.payload_offset);
        const plen: usize = @intCast(op.payload_len);
        if (start > self.payload_len or plen > self.payload_len - start) {
            return &.{};
        }
        return self.payload_buf[start .. start + plen];
    }

    pub fn recordOp(self: *CrashLog, op_in: CrashOp, payload: []const u8) RecordError!void {
        if (self.ops_len >= self.ops_buf.len) {
            self.dropped_ops +|= 1;
            return error.LogFull;
        }
        var op = op_in;
        op.seq = self.next_seq;
        op.epoch = self.current_epoch;
        self.next_seq +|= 1;

        const avail = self.payload_buf.len - self.payload_len;
        const max_u32_payload = std.math.maxInt(u32);
        const can_store = if (self.payload_len <= max_u32_payload)
            @min(@min(payload.len, avail), max_u32_payload)
        else
            0;
        if (can_store > 0) {
            op.payload_offset = @intCast(self.payload_len);
            op.payload_len = @intCast(can_store);
            @memcpy(self.payload_buf[self.payload_len .. self.payload_len + can_store], payload[0..can_store]);
            self.payload_len += can_store;
        } else {
            op.payload_offset = 0;
            op.payload_len = 0;
        }
        if (op.path_truncated) {
            self.paths_truncated +|= 1;
        }
        const expected_payload_len: u64 = if (op.kind == .write)
            @max(op.length, @as(u64, payload.len))
        else
            @as(u64, payload.len);
        if (expected_payload_len > can_store or op.payload_truncated) {
            op.payload_truncated = true;
            const lost = expected_payload_len - @min(expected_payload_len, @as(u64, can_store));
            self.payload_bytes_truncated +|= if (lost > 0) lost else 1;
        }

        self.ops_buf[self.ops_len] = op;
        self.ops_len += 1;

        if (op.kind.isBarrier()) {
            self.current_epoch +|= 1;
        }
    }

    pub fn recordOpBestEffort(self: *CrashLog, op_in: CrashOp, payload: []const u8) void {
        self.recordOp(op_in, payload) catch {};
    }

    pub fn recordWriteVectors(
        self: *CrashLog,
        op_in: CrashOp,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        written: usize,
    ) RecordError!void {
        if (self.ops_len >= self.ops_buf.len) {
            self.dropped_ops +|= 1;
            return error.LogFull;
        }
        var op = op_in;
        op.seq = self.next_seq;
        op.epoch = self.current_epoch;
        op.length = written;
        self.next_seq +|= 1;

        if (op.path_truncated) {
            self.paths_truncated +|= 1;
        }

        const avail = self.payload_buf.len - self.payload_len;
        const max_u32_payload = std.math.maxInt(u32);
        const can_store = if (self.payload_len <= max_u32_payload)
            @min(@min(written, avail), max_u32_payload)
        else
            0;

        var pos: usize = 0;
        if (can_store > 0) {
            const dst = self.payload_buf[self.payload_len .. self.payload_len + can_store];
            if (header.len > 0 and pos < can_store) {
                const n = @min(header.len, can_store - pos);
                @memcpy(dst[pos .. pos + n], header[0..n]);
                pos += n;
            }
            if (data.len > 0) {
                const prefix_count = data.len - 1;
                for (data[0..prefix_count]) |chunk| {
                    if (pos >= can_store) break;
                    const n = @min(chunk.len, can_store - pos);
                    if (n > 0) {
                        @memcpy(dst[pos .. pos + n], chunk[0..n]);
                        pos += n;
                    }
                }
                const last = data[data.len - 1];
                var rep: usize = 0;
                while (rep < splat and pos < can_store and last.len > 0) : (rep += 1) {
                    const n = @min(last.len, can_store - pos);
                    @memcpy(dst[pos .. pos + n], last[0..n]);
                    pos += n;
                }
            }
            op.payload_offset = @intCast(self.payload_len);
            op.payload_len = @intCast(pos);
            self.payload_len += pos;
        } else {
            op.payload_offset = 0;
            op.payload_len = 0;
        }

        if (written > pos or op.payload_truncated) {
            op.payload_truncated = true;
            const lost: u64 = @intCast(written - @min(written, pos));
            self.payload_bytes_truncated +|= if (lost > 0) lost else 1;
        }

        self.ops_buf[self.ops_len] = op;
        self.ops_len += 1;

        if (op.kind.isBarrier()) {
            self.current_epoch +|= 1;
        }
    }

    pub fn recordWriteVectorsBestEffort(
        self: *CrashLog,
        op_in: CrashOp,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        written: usize,
    ) void {
        self.recordWriteVectors(op_in, header, data, splat, written) catch {};
    }

    pub fn recordWrite(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        offset: u64,
        data: []const u8,
    ) RecordError!void {
        return self.recordWriteTagged(target_id, path, offset, data, 0);
    }

    pub fn recordWriteTagged(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        offset: u64,
        data: []const u8,
        tag: u32,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .write,
            .target_id = target_id,
            .offset = offset,
            .length = data.len,
            .tag = tag,
        };
        op.setPath(path);
        return self.recordOp(op, data);
    }

    pub fn recordTruncate(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        new_length: u64,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .truncate,
            .target_id = target_id,
            .length = new_length,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordRename(
        self: *CrashLog,
        old_target_id: u64,
        old_path: []const u8,
        new_target_id: u64,
        new_path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .rename,
            .target_id = old_target_id,
            .secondary_target_id = new_target_id,
        };
        op.setPath(old_path);
        op.setSecondaryPath(new_path);
        return self.recordOp(op, &.{});
    }

    pub fn recordUnlink(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .unlink,
            .target_id = target_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordCreate(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .create,
            .target_id = target_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordCreateInDir(
        self: *CrashLog,
        target_id: u64,
        dir_id: u64,
        path: []const u8,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .create,
            .target_id = target_id,
            .secondary_target_id = dir_id,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    fn recordSync(self: *CrashLog, kind: CrashOpKind, target_id: u64, path: []const u8) RecordError!void {
        var op: CrashOp = .{ .kind = kind, .target_id = target_id };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }

    pub fn recordFsync(self: *CrashLog, target_id: u64, path: []const u8) RecordError!void {
        return self.recordSync(.fsync, target_id, path);
    }

    pub fn recordFsyncFailed(self: *CrashLog, target_id: u64, path: []const u8) RecordError!void {
        return self.recordSync(.fsync_failed, target_id, path);
    }

    pub fn recordDirFsync(self: *CrashLog, target_id: u64, path: []const u8) RecordError!void {
        return self.recordSync(.dir_fsync, target_id, path);
    }

    pub fn recordDirFsyncFailed(self: *CrashLog, target_id: u64, path: []const u8) RecordError!void {
        return self.recordSync(.dir_fsync_failed, target_id, path);
    }

    pub fn recordMetadata(
        self: *CrashLog,
        target_id: u64,
        path: []const u8,
        tag: u32,
    ) RecordError!void {
        var op: CrashOp = .{
            .kind = .metadata,
            .target_id = target_id,
            .tag = tag,
        };
        op.setPath(path);
        return self.recordOp(op, &.{});
    }
};

pub const CrashOracleStatus = enum {
    passed,
    failed,
    budget_exhausted,
};

pub const MAX_ATOMIC_WRITE_BYTES: u16 = 512;

pub const CrashOracleConfig = struct {
    enable_reorders: bool = true,
    max_states: usize = 4096,
    max_reorder_states: usize = 1024,
    max_tear_states: usize = 2048,
    atomic_write_bytes: ?u16 = null,
    fail_on_dropped_ops: bool = true,
};

pub const RecoveryOutcome = union(enum) {
    ok,
    invariant_failed: []const u8,
    recovery_error: []const u8,
};

const SyncScope = enum { file, dir };

pub const Disposition = enum { durable, pending, lost };

fn syncOutcome(later_ops: []const CrashOp, scope: SyncScope, target_id: u64) Disposition {
    const synced: CrashOpKind, const failed: CrashOpKind = switch (scope) {
        .file => .{ .fsync, .fsync_failed },
        .dir => .{ .dir_fsync, .dir_fsync_failed },
    };
    for (later_ops) |later| {
        if (later.target_id != target_id) continue;
        if (later.kind == synced) return .durable;
        if (later.kind == failed) return .lost;
    }
    return .pending;
}

fn dispositionAt(ops: []const CrashOp, idx: usize, up_to: usize) Disposition {
    if (idx >= up_to) return .pending;
    const op = ops[idx];
    const later = ops[idx + 1 .. up_to];
    return switch (op.kind) {
        .fsync, .dir_fsync, .fsync_failed, .dir_fsync_failed => .durable,
        .write, .truncate, .metadata => syncOutcome(later, .file, op.target_id),
        .create => syncOutcome(later, .dir, if (op.secondary_target_id != 0) op.secondary_target_id else op.target_id),
        .unlink => syncOutcome(later, .dir, op.target_id),
        .rename => blk: {
            const source = syncOutcome(later, .dir, op.target_id);
            if (op.secondary_target_id == 0) break :blk source;
            const destination = syncOutcome(later, .dir, op.secondary_target_id);
            if (source == .lost or destination == .lost) break :blk .lost;
            break :blk if (source == .durable) destination else .pending;
        },
    };
}

pub const TornWrite = struct {
    op_index: usize,
    kept_start: u32,
    kept_end: u32,

    fn apply(self: TornWrite, op: CrashOp) CrashOp {
        var torn = op;
        torn.offset += self.kept_start;
        torn.payload_offset += self.kept_start;
        torn.payload_len = self.kept_end - self.kept_start;
        torn.length = torn.payload_len;
        return torn;
    }
};

const TearIterator = struct {
    op: CrashOp,
    op_index: usize,
    unit: u64,
    cut: u64,
    keep_tail: bool = false,

    fn init(op: CrashOp, op_index: usize, unit: u16) TearIterator {
        return .{ .op = op, .op_index = op_index, .unit = unit, .cut = unit - op.offset % unit };
    }

    fn next(self: *TearIterator) ?TornWrite {
        if (self.op.kind != .write or self.cut >= self.op.payload_len) return null;
        const cut: u32 = @intCast(self.cut);
        defer {
            if (self.keep_tail) self.cut += self.unit;
            self.keep_tail = !self.keep_tail;
        }
        return .{
            .op_index = self.op_index,
            .kept_start = if (self.keep_tail) cut else 0,
            .kept_end = if (self.keep_tail) self.op.payload_len else cut,
        };
    }
};

pub const CrashState = struct {
    log: *const CrashLog,
    epoch_index: u32,
    durable_prefix_len: usize,
    durable_count: usize,
    epoch_end: usize,
    pending_start: usize,
    pending_len: usize,
    applied_op_mask: u64,
    applied_count: usize,
    prefix_count: ?usize,
    applied_ops_slice: []const usize,
    is_reorder: bool,
    torn_write: ?TornWrite = null,

    pub fn isOpDurable(self: *const CrashState, op_idx: usize) bool {
        return self.disposition(op_idx) == .durable;
    }

    pub fn disposition(self: *const CrashState, op_idx: usize) Disposition {
        return dispositionAt(self.log.items(), op_idx, self.durable_prefix_len);
    }

    pub const DurableOpIterator = struct {
        state: *const CrashState,
        cursor: usize = 0,

        pub fn next(self: *DurableOpIterator) ?CrashOp {
            while (self.cursor < self.state.durable_prefix_len) {
                const idx = self.cursor;
                self.cursor += 1;
                if (self.state.isOpDurable(idx)) return self.state.log.items()[idx];
            }
            return null;
        }
    };

    pub fn durableOps(self: *const CrashState) DurableOpIterator {
        return .{ .state = self };
    }

    pub fn pendingOps(self: *const CrashState) []const CrashOp {
        return self.log.items()[self.pending_start..self.epoch_end];
    }

    pub fn appliedOps(self: *const CrashState) []const usize {
        return self.applied_ops_slice;
    }

    pub fn isPendingOpApplied(self: *const CrashState, rel_idx: usize) bool {
        if (rel_idx >= self.pending_len) return false;
        if (self.prefix_count) |k| {
            return rel_idx < k;
        }
        if (rel_idx >= 64) return false;
        return ((self.applied_op_mask >> @intCast(rel_idx)) & 1) != 0;
    }

    pub const VisibleOpIterator = struct {
        state: *const CrashState,
        cursor: usize = 0,
        pending_seen: usize = 0,

        pub fn next(self: *VisibleOpIterator) ?CrashOp {
            const all_ops = self.state.log.items();
            while (self.cursor < self.state.epoch_end) {
                const idx = self.cursor;
                self.cursor += 1;
                const op = all_ops[idx];
                switch (self.state.disposition(idx)) {
                    .durable => return op,
                    .lost => continue,
                    .pending => {},
                }
                if (!op.kind.isBarrier()) {
                    const rank = self.pending_seen;
                    self.pending_seen += 1;
                    if (self.state.isPendingOpApplied(rank)) {
                        const torn = self.state.torn_write orelse return op;
                        return if (torn.op_index == idx) torn.apply(op) else op;
                    }
                }
            }
            return null;
        }
    };

    pub fn visibleOpIterator(self: *const CrashState) VisibleOpIterator {
        return .{ .state = self };
    }
};

pub const CrashFailure = struct {
    epoch_index: u32 = 0,
    durable_prefix_len: usize = 0,
    applied_op_mask: u64 = 0,
    applied_count: usize = 0,
    applied_ops_len: usize = 0,
    applied_ops: [max_tracked_applied_ops]usize = @splat(0),
    is_reorder: bool = false,
    torn_write: ?TornWrite = null,
    failed_invariant_id: ?[]const u8 = null,
    error_code: ?[]const u8 = null,

    pub fn appliedOps(self: *const CrashFailure) []const usize {
        return self.applied_ops[0..self.applied_ops_len];
    }
};

pub const CrashOracleResult = struct {
    status: CrashOracleStatus,
    states_checked: usize = 0,
    reorder_states_checked: usize = 0,
    tear_states_checked: usize = 0,
    epochs_checked: u32 = 0,
    failure: ?CrashFailure = null,

    pub fn passed(self: CrashOracleResult) bool {
        return self.status == .passed;
    }

    pub fn writeSummary(self: CrashOracleResult, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("crash_oracle {s} (states={d}, epochs={d}", .{
            @tagName(self.status),
            self.states_checked,
            self.epochs_checked,
        });
        if (self.reorder_states_checked > 0) {
            try writer.print(", reorders={d}", .{self.reorder_states_checked});
        }
        if (self.tear_states_checked > 0) {
            try writer.print(", tears={d}", .{self.tear_states_checked});
        }
        try writer.writeAll(")");
        if (self.failure) |f| {
            try writer.print(" at epoch={d} durable_prefix={d} applied={d} mask=0x{x}", .{
                f.epoch_index,
                f.durable_prefix_len,
                f.applied_count,
                f.applied_op_mask,
            });
            if (f.is_reorder) {
                try writer.writeAll(" [reorder]");
            }
            if (f.torn_write) |torn| {
                try writer.print(" [torn op={d} kept={d}..{d}]", .{ torn.op_index, torn.kept_start, torn.kept_end });
            }
            if (f.failed_invariant_id) |inv| {
                try writer.print(" (invariant={s})", .{inv});
            } else if (f.error_code) |err_code| {
                try writer.print(" (error={s})", .{err_code});
            }
        }
    }

    pub fn format(self: CrashOracleResult, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return self.writeSummary(writer);
    }

    pub fn writeJson(self: CrashOracleResult, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("{\"status\":");
        try trace.writeJsonString(writer, @tagName(self.status));
        try writer.print(
            ",\"states_checked\":{d},\"reorder_states_checked\":{d},\"tear_states_checked\":{d},\"epochs_checked\":{d},\"failure\":",
            .{
                self.states_checked,
                self.reorder_states_checked,
                self.tear_states_checked,
                self.epochs_checked,
            },
        );
        if (self.failure) |f| {
            try writer.print(
                "{{\"epoch_index\":{d},\"durable_prefix_len\":{d},\"applied_op_mask\":{d},\"applied_count\":{d},\"applied_ops\":[",
                .{
                    f.epoch_index,
                    f.durable_prefix_len,
                    f.applied_op_mask,
                    f.applied_count,
                },
            );
            for (f.appliedOps(), 0..) |op_idx, i| {
                if (i > 0) try writer.writeByte(',');
                try writer.print("{d}", .{op_idx});
            }
            try writer.print("],\"is_reorder\":{},\"torn_write\":", .{f.is_reorder});
            if (f.torn_write) |torn| {
                try writer.print("{{\"op_index\":{d},\"kept_start\":{d},\"kept_end\":{d}}}", .{ torn.op_index, torn.kept_start, torn.kept_end });
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"failed_invariant_id\":");
            if (f.failed_invariant_id) |inv| {
                try trace.writeJsonString(writer, inv);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeAll(",\"error_code\":");
            if (f.error_code) |err_code| {
                try trace.writeJsonString(writer, err_code);
            } else {
                try writer.writeAll("null");
            }
            try writer.writeByte('}');
        } else {
            try writer.writeAll("null");
        }
        try writer.writeByte('}');
    }
};

pub const SbppCrashAction = struct {
    epoch_index: u32,
    durable_prefix_len: u32,
    applied_op_mask: u64,
    applied_op_count: u32,
    is_reorder: bool,
};

pub const SbppStepError = error{TornWriteUnsupported};

pub fn makeSbppRecoveryStep(state: *const CrashState) SbppStepError!trace.TraceStep(SbppCrashAction) {
    if (state.torn_write != null) return error.TornWriteUnsupported;
    return .{
        .action = .{
            .epoch_index = state.epoch_index,
            .durable_prefix_len = @intCast(@min(state.durable_prefix_len, std.math.maxInt(u32))),
            .applied_op_mask = state.applied_op_mask,
            .applied_op_count = @intCast(@min(state.applied_count, std.math.maxInt(u32))),
            .is_reorder = state.is_reorder,
        },
        .fault_plan = .{},
    };
}

pub fn encodeSbppRecoveryStepInto(
    step_idx: u32,
    state: *const CrashState,
    out: []u8,
) (trace.TraceError || SbppStepError)![]const u8 {
    return sbpp_wire.encodeStepPayloadInto(SbppCrashAction, step_idx, try makeSbppRecoveryStep(state), out);
}

pub fn outcomeFromSbppResult(res: sbpp_wire.StepResultPayload) RecoveryOutcome {
    return switch (res.outcome) {
        .ok => .ok,
        .invariant_fail => .{ .invariant_failed = "sbpp_invariant_fail" },
        .expected_err => .{ .recovery_error = "sbpp_expected_err" },
    };
}

fn prefixMask(k: usize) u64 {
    if (k == 0) return 0;
    if (k >= 64) return std.math.maxInt(u64);
    return (@as(u64, 1) << @intCast(k)) - 1;
}

fn isContiguousPrefixMask(mask: u64) bool {
    return (mask & (mask +% 1)) == 0;
}

fn buildFailure(state: *const CrashState, outcome: RecoveryOutcome) CrashFailure {
    var failure: CrashFailure = .{
        .epoch_index = state.epoch_index,
        .durable_prefix_len = state.durable_prefix_len,
        .applied_op_mask = state.applied_op_mask,
        .applied_count = state.applied_count,
        .is_reorder = state.is_reorder,
        .torn_write = state.torn_write,
    };
    const copy_len = @min(state.applied_ops_slice.len, max_tracked_applied_ops);
    if (copy_len > 0) {
        @memcpy(failure.applied_ops[0..copy_len], state.applied_ops_slice[0..copy_len]);
    }
    failure.applied_ops_len = copy_len;
    switch (outcome) {
        .ok => {},
        .invariant_failed => |inv| failure.failed_invariant_id = inv,
        .recovery_error => |err_code| failure.error_code = err_code,
    }
    return failure;
}

const max_reordered_ops: usize = 63;

const Epoch = struct {
    index: u32,
    frontier: usize,
    end: usize,
    durable_count: usize = 0,
    pending_len: usize = 0,
};

const Cut = struct {
    mask: u64,
    count: usize,
    prefix_count: ?usize,
    applied: []const usize,
    torn: ?TornWrite,

    fn prefix(pending: []const usize, k: usize, torn: ?TornWrite) Cut {
        return .{
            .mask = prefixMask(k),
            .count = k,
            .prefix_count = k,
            .applied = pending[0..@min(k, pending.len)],
            .torn = torn,
        };
    }

    fn reorder(pending: []const usize, mask: u64, torn: ?TornWrite, buf: []usize) Cut {
        var count: usize = 0;
        for (pending, 0..) |op_index, rank| {
            if ((mask >> @intCast(rank)) & 1 == 0) continue;
            buf[count] = op_index;
            count += 1;
        }
        return .{ .mask = mask, .count = count, .prefix_count = null, .applied = buf[0..count], .torn = torn };
    }
};

pub const CrashOracle = struct {
    fn visit(
        log: *const CrashLog,
        config: CrashOracleConfig,
        context: anytype,
        comptime checkFn: fn (@TypeOf(context), *const CrashState) RecoveryOutcome,
        result: *CrashOracleResult,
        epoch: Epoch,
        cut: Cut,
    ) bool {
        const is_reorder = cut.prefix_count == null;
        if (result.states_checked >= config.max_states or
            (is_reorder and result.reorder_states_checked >= config.max_reorder_states) or
            (cut.torn != null and result.tear_states_checked >= config.max_tear_states))
        {
            result.status = .budget_exhausted;
            return false;
        }
        const state: CrashState = .{
            .log = log,
            .epoch_index = epoch.index,
            .durable_prefix_len = epoch.frontier,
            .durable_count = epoch.durable_count,
            .epoch_end = epoch.end,
            .pending_start = epoch.frontier,
            .pending_len = epoch.pending_len,
            .applied_op_mask = cut.mask,
            .applied_count = cut.count,
            .prefix_count = cut.prefix_count,
            .applied_ops_slice = cut.applied,
            .is_reorder = is_reorder,
            .torn_write = cut.torn,
        };
        result.states_checked += 1;
        result.reorder_states_checked += @intFromBool(is_reorder);
        result.tear_states_checked += @intFromBool(cut.torn != null);
        const outcome = checkFn(context, &state);
        if (outcome == .ok) return true;
        result.status = .failed;
        result.failure = buildFailure(&state, outcome);
        return false;
    }

    fn checkLogCompleteness(log: *const CrashLog) ?[]const u8 {
        if (log.dropped_ops > 0) return "crash_log_overflow";
        if (log.unsupported_ops > 0) return "crash_log_unsupported_op";
        if (log.payload_bytes_truncated > 0) return "crash_log_payload_truncated";
        if (log.paths_truncated > 0) return "crash_log_path_truncated";
        for (log.items()) |op| {
            if (op.payload_truncated) return "crash_log_payload_truncated";
            if (op.path_truncated) return "crash_log_path_truncated";
        }
        return null;
    }

    fn checkWriteRanges(log: *const CrashLog) ?[]const u8 {
        for (log.items()) |op| {
            if (op.kind != .write) continue;
            _ = std.math.add(u64, op.offset, @max(op.length, op.payload_len)) catch return "crash_log_write_range_overflow";
            _ = std.math.add(u32, op.payload_offset, op.payload_len) catch return "crash_log_payload_range_overflow";
        }
        return null;
    }

    fn rejected(log: *const CrashLog, error_code: []const u8) CrashOracleResult {
        return .{
            .status = .failed,
            .failure = .{
                .epoch_index = log.current_epoch,
                .durable_prefix_len = log.len(),
                .error_code = error_code,
            },
        };
    }

    pub fn run(
        log: *const CrashLog,
        config: CrashOracleConfig,
        context: anytype,
        comptime checkFn: fn (@TypeOf(context), *const CrashState) RecoveryOutcome,
    ) CrashOracleResult {
        if (config.fail_on_dropped_ops) {
            if (checkLogCompleteness(log)) |err_code| return rejected(log, err_code);
        }
        if (checkWriteRanges(log)) |err_code| return rejected(log, err_code);
        if (config.atomic_write_bytes) |unit| {
            if (unit == 0 or unit > MAX_ATOMIC_WRITE_BYTES or !std.math.isPowerOfTwo(unit)) return rejected(log, "invalid_atomic_write_bytes");
        }

        const ops = log.items();
        var result: CrashOracleResult = .{ .status = .passed };
        var applied_buf: [max_tracked_applied_ops]usize = undefined;
        var pending_buf: [max_tracked_applied_ops]usize = undefined;

        const Pass = enum { prefixes, tears, reorders, torn_reorders };
        for (std.enums.values(Pass)) |pass| {
            const tears_writes = pass == .tears or pass == .torn_reorders;
            const reorders = pass == .reorders or pass == .torn_reorders;
            if (tears_writes and config.atomic_write_bytes == null) continue;
            if (reorders and !config.enable_reorders) continue;
            var cursor: usize = 0;
            var epoch_index: u32 = 0;

            while (true) {
                const durable_frontier = cursor;
                while (cursor < ops.len and !ops[cursor].kind.isBarrier()) {
                    cursor += 1;
                }
                const hit_barrier = cursor < ops.len;
                if (pass == .prefixes) result.epochs_checked = epoch_index + 1;

                var epoch: Epoch = .{ .index = epoch_index, .frontier = durable_frontier, .end = cursor };
                for (0..epoch.end) |idx| {
                    switch (dispositionAt(ops, idx, durable_frontier)) {
                        .durable => epoch.durable_count += 1,
                        .lost => {},
                        .pending => {
                            if (epoch.pending_len < pending_buf.len) pending_buf[epoch.pending_len] = idx;
                            epoch.pending_len += 1;
                        },
                    }
                }
                const pending = pending_buf[0..@min(epoch.pending_len, pending_buf.len)];
                const mask_bits = @min(epoch.pending_len, max_reordered_ops);

                switch (pass) {
                    .prefixes => for (0..epoch.pending_len + 1) |k| {
                        const cut: Cut = .prefix(pending, k, null);
                        if (!visit(log, config, context, checkFn, &result, epoch, cut)) return result;
                    },
                    .tears => for (pending, 0..) |op_index, rank| {
                        var tears: TearIterator = .init(ops[op_index], op_index, config.atomic_write_bytes.?);
                        while (tears.next()) |torn| {
                            for (rank + 1..pending.len + 1) |k| {
                                const cut: Cut = .prefix(pending, k, torn);
                                if (!visit(log, config, context, checkFn, &result, epoch, cut)) return result;
                            }
                        }
                    },
                    .reorders => {
                        var mask: u64 = 1;
                        while (mask <= prefixMask(mask_bits)) : (mask += 1) {
                            if (isContiguousPrefixMask(mask)) continue;
                            const cut: Cut = .reorder(pending, mask, null, &applied_buf);
                            if (!visit(log, config, context, checkFn, &result, epoch, cut)) return result;
                        }
                    },
                    .torn_reorders => for (pending[0..mask_bits], 0..) |op_index, rank| {
                        var first_tear: TearIterator = .init(ops[op_index], op_index, config.atomic_write_bytes.?);
                        if (first_tear.next() == null) continue;
                        const below = prefixMask(rank);
                        var others: u64 = 0;
                        while (others <= prefixMask(mask_bits - 1)) : (others += 1) {
                            const mask = ((others & ~below) << 1) | (below + 1) | (others & below);
                            if (isContiguousPrefixMask(mask)) continue;
                            var tears: TearIterator = .init(ops[op_index], op_index, config.atomic_write_bytes.?);
                            while (tears.next()) |torn| {
                                const cut: Cut = .reorder(pending, mask, torn, &applied_buf);
                                if (!visit(log, config, context, checkFn, &result, epoch, cut)) return result;
                            }
                        }
                    },
                }
                const enumerable: usize = switch (pass) {
                    .prefixes => epoch.pending_len,
                    .tears => pending.len,
                    .reorders, .torn_reorders => mask_bits,
                };
                if (epoch.pending_len > enumerable) {
                    result.status = .budget_exhausted;
                    return result;
                }

                if (!hit_barrier) break;
                cursor += 1;
                epoch_index +|= 1;
            }
        }

        return result;
    }

    pub fn runSbpp(
        log: *const CrashLog,
        config: CrashOracleConfig,
        context: anytype,
        comptime stepFn: fn (@TypeOf(context), u32, trace.TraceStep(SbppCrashAction)) anyerror!sbpp_wire.StepResultPayload,
    ) CrashOracleResult {
        if (config.atomic_write_bytes != null) return rejected(log, "sbpp_torn_writes_unsupported");
        const Adapter = struct {
            inner: @TypeOf(context),
            step_idx: u32 = 0,

            fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
                const idx = self.step_idx;
                self.step_idx +|= 1;
                const step = makeSbppRecoveryStep(state) catch |err| return .{ .recovery_error = @errorName(err) };
                const res = stepFn(self.inner, idx, step) catch |err| {
                    return .{ .recovery_error = @errorName(err) };
                };
                return outcomeFromSbppResult(res);
            }
        };
        var adapter: Adapter = .{ .inner = context };
        return run(log, config, &adapter, Adapter.check);
    }
};

const TestFileSlot = enum(u64) {
    data_tmp = 1,
    data_live = 2,
    meta_live = 3,
    dir_root = 4,
};

const TestDiskModel = struct {
    tmp_exists: bool = false,
    tmp_len: usize = 0,
    tmp_buf: [32]u8 = @splat(0),
    live_exists: bool = false,
    live_len: usize = 0,
    live_buf: [32]u8 = @splat(0),
    meta_expected_checksum: u8 = 0,
    meta_written: bool = false,

    fn applyState(state: *const CrashState) TestDiskModel {
        var disk: TestDiskModel = .{};
        var it = state.visibleOpIterator();
        while (it.next()) |op| {
            switch (op.kind) {
                .create => {
                    if (op.target_id == @backingInt(TestFileSlot.data_tmp)) {
                        disk.tmp_exists = true;
                        disk.tmp_len = 0;
                    }
                },
                .write => {
                    const payload = state.log.payloadOf(op);
                    if (op.target_id == @backingInt(TestFileSlot.data_tmp)) {
                        disk.tmp_exists = true;
                        const off: usize = @intCast(@min(op.offset, disk.tmp_buf.len));
                        const copy_len = @min(payload.len, disk.tmp_buf.len - off);
                        if (copy_len > 0) {
                            @memcpy(disk.tmp_buf[off .. off + copy_len], payload[0..copy_len]);
                            disk.tmp_len = @max(disk.tmp_len, off + copy_len);
                        }
                    } else if (op.target_id == @backingInt(TestFileSlot.data_live)) {
                        disk.live_exists = true;
                        const off: usize = @intCast(@min(op.offset, disk.live_buf.len));
                        const copy_len = @min(payload.len, disk.live_buf.len - off);
                        if (copy_len > 0) {
                            @memcpy(disk.live_buf[off .. off + copy_len], payload[0..copy_len]);
                            disk.live_len = @max(disk.live_len, off + copy_len);
                        }
                    } else if (op.target_id == @backingInt(TestFileSlot.meta_live) and payload.len >= 1) {
                        disk.meta_written = true;
                        disk.meta_expected_checksum = payload[0];
                    }
                },
                .rename => {
                    if (std.mem.eql(u8, op.path(), "state.tmp") and std.mem.eql(u8, op.secondaryPath(), "state.bin")) {
                        disk.live_exists = disk.tmp_exists;
                        disk.live_len = disk.tmp_len;
                        disk.live_buf = disk.tmp_buf;
                        disk.tmp_exists = false;
                        disk.tmp_len = 0;
                    }
                },
                .unlink => {
                    if (op.target_id == @backingInt(TestFileSlot.data_tmp)) {
                        disk.tmp_exists = false;
                        disk.tmp_len = 0;
                    }
                },
                .truncate => {
                    if (op.target_id == @backingInt(TestFileSlot.data_live)) {
                        disk.live_len = @intCast(@min(op.length, disk.live_buf.len));
                    }
                },
                .fsync, .dir_fsync, .fsync_failed, .dir_fsync_failed, .metadata => {},
            }
        }
        return disk;
    }

    fn checksum(bytes: []const u8) u8 {
        var acc: u8 = 0;
        for (bytes) |b| acc ^= b;
        return acc;
    }

    fn checkAtomicRecovery(_: void, state: *const CrashState) RecoveryOutcome {
        const disk = applyState(state);
        if (disk.live_exists) {
            if (disk.live_len != 8) return .{ .invariant_failed = "torn_live_length" };
            const expected_sum = checksum(disk.live_buf[0..7]);
            if (disk.live_buf[7] != expected_sum) return .{ .invariant_failed = "live_checksum_mismatch" };
        }
        if (disk.meta_written) {
            if (!disk.live_exists or disk.live_len != 8) {
                return .{ .invariant_failed = "meta_without_live_data" };
            }
            if (disk.live_buf[7] != disk.meta_expected_checksum) {
                return .{ .invariant_failed = "meta_checksum_mismatch" };
            }
        }
        return .ok;
    }
};

test "CrashOracle passes clean atomic temp-write + fsync + rename + dir_fsync protocol" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    var record = [_]u8{ 'S', 'I', 'N', 'E', 'B', 'A', 'R', 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);

    try log.recordCreateInDir(@backingInt(TestFileSlot.data_tmp), @backingInt(TestFileSlot.dir_root), "state.tmp");
    try log.recordWrite(@backingInt(TestFileSlot.data_tmp), "state.tmp", 0, &record);
    try log.recordFsync(@backingInt(TestFileSlot.data_tmp), "state.tmp");
    try log.recordRename(@backingInt(TestFileSlot.dir_root), "state.tmp", @backingInt(TestFileSlot.dir_root), "state.bin");
    try log.recordDirFsync(@backingInt(TestFileSlot.dir_root), ".");
    try log.recordWrite(@backingInt(TestFileSlot.meta_live), "meta.bin", 0, &.{record[7]});
    try log.recordFsync(@backingInt(TestFileSlot.meta_live), "meta.bin");

    const res = CrashOracle.run(&log, .{}, {}, TestDiskModel.checkAtomicRecovery);
    try std.testing.expectEqual(CrashOracleStatus.passed, res.status);
    try std.testing.expect(res.passed());
    try std.testing.expectEqual(@as(?CrashFailure, null), res.failure);
    try std.testing.expectEqual(@as(u32, 4), res.epochs_checked);
    try std.testing.expect(res.states_checked >= 8);
    try std.testing.expectEqual(@as(usize, 2), res.reorder_states_checked);

    var summary_buf: [256]u8 = undefined;
    var summary_writer = std.Io.Writer.fixed(&summary_buf);
    try res.writeSummary(&summary_writer);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "crash_oracle passed") != null);

    var json_buf: [512]u8 = undefined;
    var json_writer = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&json_writer);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"status\":\"passed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"failure\":null") != null);
}

test "CrashOracle catches missing fsync before rename via reorder enumeration" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    var record = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);

    try log.recordCreate(@backingInt(TestFileSlot.data_tmp), "state.tmp");
    try log.recordWrite(@backingInt(TestFileSlot.data_tmp), "state.tmp", 0, &record);
    try log.recordRename(@backingInt(TestFileSlot.dir_root), "state.tmp", @backingInt(TestFileSlot.dir_root), "state.bin");

    const res = CrashOracle.run(&log, .{}, {}, TestDiskModel.checkAtomicRecovery);

    try log.recordDirFsync(@backingInt(TestFileSlot.dir_root), ".");
    const by_prefix = CrashOracle.run(&log, .{}, {}, TestDiskModel.checkAtomicRecovery);
    try std.testing.expectEqual(CrashOracleStatus.failed, by_prefix.status);
    try std.testing.expectEqual(@as(u32, 1), by_prefix.failure.?.epoch_index);
    try std.testing.expect(!by_prefix.failure.?.is_reorder);
    try std.testing.expectEqualStrings("torn_live_length", by_prefix.failure.?.failed_invariant_id.?);
    try std.testing.expectEqual(@as(usize, 0), by_prefix.reorder_states_checked);

    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    try std.testing.expect(!res.passed());
    const f = res.failure.?;
    try std.testing.expectEqual(@as(u32, 0), f.epoch_index);
    try std.testing.expectEqual(@as(usize, 0), f.durable_prefix_len);
    try std.testing.expect(f.is_reorder);
    try std.testing.expectEqual(@as(u64, 0b101), f.applied_op_mask);
    try std.testing.expectEqualSlices(usize, &.{ 0, 2 }, f.appliedOps());
    try std.testing.expectEqualStrings("torn_live_length", f.failed_invariant_id.?);

    var summary_buf: [256]u8 = undefined;
    var summary_writer = std.Io.Writer.fixed(&summary_buf);
    try res.format(&summary_writer);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "crash_oracle failed") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "torn_live_length") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "[reorder]") != null);

    var json_buf: [512]u8 = undefined;
    var json_writer = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&json_writer);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"status\":\"failed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"applied_ops\":[0,2]") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"failed_invariant_id\":\"torn_live_length\"") != null);
}

test "CrashOracle catches torn un-fsynced metadata-before-data prefix deterministically" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    var record = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);

    try log.recordWrite(@backingInt(TestFileSlot.meta_live), "meta.bin", 0, &.{record[7]});
    try log.recordWrite(@backingInt(TestFileSlot.data_live), "state.bin", 0, &record);
    try log.recordFsync(@backingInt(TestFileSlot.data_live), "state.bin");

    const res = CrashOracle.run(&log, .{ .enable_reorders = false }, {}, TestDiskModel.checkAtomicRecovery);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    const f = res.failure.?;
    try std.testing.expectEqual(@as(u32, 0), f.epoch_index);
    try std.testing.expectEqual(@as(usize, 0), f.durable_prefix_len);
    try std.testing.expect(!f.is_reorder);
    try std.testing.expectEqual(@as(u64, 0b1), f.applied_op_mask);
    try std.testing.expectEqualSlices(usize, &.{0}, f.appliedOps());
    try std.testing.expectEqualStrings("meta_without_live_data", f.failed_invariant_id.?);
}

test "CrashOracle returns budget_exhausted cleanly when max_states or max_reorder_states is hit" {
    var log = try CrashLog.initCapacity(std.testing.allocator, 16, 128);
    defer log.deinit(std.testing.allocator);

    for (0..5) |i| {
        try log.recordWrite(1, "wal.log", @intCast(i * 4), "abcd");
    }
    try log.recordFsync(1, "wal.log");

    const alwaysOk = struct {
        fn check(_: void, _: *const CrashState) RecoveryOutcome {
            return .ok;
        }
    }.check;

    const hit_reorders = CrashOracle.run(&log, .{
        .enable_reorders = true,
        .max_states = 1000,
        .max_reorder_states = 4,
    }, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, hit_reorders.status);
    try std.testing.expect(!hit_reorders.passed());
    try std.testing.expectEqual(@as(usize, 4), hit_reorders.reorder_states_checked);

    const hit_states = CrashOracle.run(&log, .{
        .enable_reorders = false,
        .max_states = 3,
    }, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, hit_states.status);
    try std.testing.expectEqual(@as(usize, 3), hit_states.states_checked);

    const zero_reorders = CrashOracle.run(&log, .{
        .enable_reorders = true,
        .max_states = 100,
        .max_reorder_states = 0,
    }, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, zero_reorders.status);
}

test "CrashLog bounded capacity reports LogFull and CrashOracle rejects overflowed logs" {
    var ops_storage: [2]CrashOp = undefined;
    var payload_storage: [8]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    try log.recordWrite(1, "a", 0, "1234");
    try log.recordFsync(1, "a");
    try std.testing.expectError(error.LogFull, log.recordWrite(1, "a", 4, "5678"));
    try std.testing.expectEqual(@as(u64, 1), log.dropped_ops);

    const alwaysOk = struct {
        fn check(_: void, _: *const CrashState) RecoveryOutcome {
            return .ok;
        }
    }.check;

    const res = CrashOracle.run(&log, .{}, {}, alwaysOk);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    try std.testing.expectEqualStrings("crash_log_overflow", res.failure.?.error_code.?);
}

test "CrashOracle SBPP adapter encodes crash steps and translates StepResultPayload outcomes" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    try log.recordWrite(1, "wal.log", 0, "hdr");
    try log.recordWrite(2, "idx.bin", 0, "ptr");
    try log.recordFsync(2, "idx.bin");

    const MockWorker = struct {
        steps_seen: usize = 0,
        fail_on_reorder: bool = false,

        fn runStep(
            self: *@This(),
            step_idx: u32,
            step: trace.TraceStep(SbppCrashAction),
        ) !sbpp_wire.StepResultPayload {
            self.steps_seen += 1;
            var wire_buf: [256]u8 = undefined;
            const encoded = try sbpp_wire.encodeStepPayloadInto(SbppCrashAction, step_idx, step, &wire_buf);
            const decoded = try sbpp_wire.decodeStepPayload(SbppCrashAction, encoded);
            try std.testing.expectEqual(step_idx, decoded.step_index);
            try std.testing.expectEqual(step.action, decoded.step.action);

            if (self.fail_on_reorder and decoded.step.action.is_reorder) {
                return .{ .outcome = .invariant_fail, .observable_digest = decoded.step.action.applied_op_mask };
            }
            return .{ .outcome = .ok, .observable_digest = step_idx };
        }
    };

    var ok_worker: MockWorker = .{};
    const pass_res = CrashOracle.runSbpp(&log, .{}, &ok_worker, MockWorker.runStep);
    try std.testing.expectEqual(CrashOracleStatus.passed, pass_res.status);
    try std.testing.expectEqual(pass_res.states_checked, ok_worker.steps_seen);

    var fail_worker: MockWorker = .{ .fail_on_reorder = true };
    const fail_res = CrashOracle.runSbpp(&log, .{}, &fail_worker, MockWorker.runStep);
    try std.testing.expectEqual(CrashOracleStatus.failed, fail_res.status);
    try std.testing.expect(fail_res.failure.?.is_reorder);
    try std.testing.expectEqualStrings("sbpp_invariant_fail", fail_res.failure.?.failed_invariant_id.?);
}

test "CrashOracle does not treat single-file fsync as a global barrier across files" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    try log.recordWrite(1, "data.bin", 0, "DATA");
    try log.recordWrite(2, "commit.bin", 0, "OK");
    try log.recordFsync(2, "commit.bin");

    const Checker = struct {
        saw_commit_without_data_post_fsync: bool = false,

        fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
            var has_data = false;
            var has_commit = false;
            var it = state.visibleOpIterator();
            while (it.next()) |op| {
                if (op.kind == .write and op.target_id == 1) has_data = true;
                if (op.kind == .write and op.target_id == 2) has_commit = true;
            }
            if (state.epoch_index == 1 and has_commit and !has_data) {
                self.saw_commit_without_data_post_fsync = true;
                return .{ .invariant_failed = "commit_durable_without_data" };
            }
            return .ok;
        }
    };

    var checker: Checker = .{};
    const res = CrashOracle.run(&log, .{ .enable_reorders = false }, &checker, Checker.check);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    try std.testing.expect(checker.saw_commit_without_data_post_fsync);
    try std.testing.expectEqualStrings("commit_durable_without_data", res.failure.?.failed_invariant_id.?);
}

test "CrashOracle does not let file fsync make parent directory create durable" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    try log.recordCreateInDir(10, 99, "entry.bin");
    try log.recordWrite(10, "entry.bin", 0, "payload");
    try log.recordFsync(10, "entry.bin");

    const Checker = struct {
        saw_missing_create_after_file_fsync: bool = false,

        fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
            var saw_create = false;
            var saw_write = false;
            var it = state.visibleOpIterator();
            while (it.next()) |op| {
                if (op.kind == .create and op.target_id == 10) saw_create = true;
                if (op.kind == .write and op.target_id == 10) saw_write = true;
            }
            if (state.epoch_index == 1 and saw_write and !saw_create) {
                self.saw_missing_create_after_file_fsync = true;
            }
            return .ok;
        }
    };

    var checker: Checker = .{};
    const res = CrashOracle.run(&log, .{ .enable_reorders = false }, &checker, Checker.check);
    try std.testing.expectEqual(CrashOracleStatus.passed, res.status);
    try std.testing.expect(checker.saw_missing_create_after_file_fsync);
}

test "CrashOracle fails closed on truncated payloads, truncated paths, and unsupported ops" {
    const alwaysOk = struct {
        fn check(_: void, _: *const CrashState) RecoveryOutcome {
            return .ok;
        }
    }.check;

    {
        var ops_storage: [4]CrashOp = undefined;
        var payload_storage: [4]u8 = undefined;
        var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
        try log.recordWrite(1, "a.bin", 0, "01234567");
        try std.testing.expect(!log.isComplete());
        const res = CrashOracle.run(&log, .{}, {}, alwaysOk);
        try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
        try std.testing.expectEqualStrings("crash_log_payload_truncated", res.failure.?.error_code.?);
    }

    {
        var ops_storage: [4]CrashOp = undefined;
        var payload_storage: [16]u8 = undefined;
        var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
        const long_path: [max_inline_path_len + 8]u8 = @splat('a');
        try log.recordCreate(1, &long_path);
        try std.testing.expect(!log.isComplete());
        const res = CrashOracle.run(&log, .{}, {}, alwaysOk);
        try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
        try std.testing.expectEqualStrings("crash_log_path_truncated", res.failure.?.error_code.?);
    }

    {
        var ops_storage: [4]CrashOp = undefined;
        var payload_storage: [16]u8 = undefined;
        var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
        log.recordUnsupportedOp();
        try std.testing.expect(!log.isComplete());
        const res = CrashOracle.run(&log, .{}, {}, alwaysOk);
        try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
        try std.testing.expectEqualStrings("crash_log_unsupported_op", res.failure.?.error_code.?);
    }
}

test "CrashFailure preserves exact applied_count for prefixes exceeding 64 ops" {
    var ops_storage: [80]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);

    for (0..70) |i| {
        try log.recordWrite(1, "big.log", @intCast(i), "x");
    }

    const Checker = struct {
        fn check(_: void, state: *const CrashState) RecoveryOutcome {
            if (state.applied_count == 68) {
                return .{ .invariant_failed = "prefix_68_fail" };
            }
            return .ok;
        }
    };

    const res = CrashOracle.run(&log, .{ .enable_reorders = false, .max_states = 128 }, {}, Checker.check);
    try std.testing.expectEqual(CrashOracleStatus.failed, res.status);
    const f = res.failure.?;
    try std.testing.expectEqual(@as(usize, 68), f.applied_count);
    try std.testing.expectEqual(@as(usize, max_tracked_applied_ops), f.appliedOps().len);

    var summary_buf: [256]u8 = undefined;
    var summary_writer = std.Io.Writer.fixed(&summary_buf);
    try res.writeSummary(&summary_writer);
    try std.testing.expect(std.mem.indexOf(u8, summary_writer.buffered(), "applied=68") != null);

    var json_buf: [1024]u8 = undefined;
    var json_writer = std.Io.Writer.fixed(&json_buf);
    try res.writeJson(&json_writer);
    try std.testing.expect(std.mem.indexOf(u8, json_writer.buffered(), "\"applied_count\":68") != null);
}

test "CrashLog.initCapacity and deinit free in LIFO order" {
    var backing: [4096]u8 align(@alignOf(CrashOp)) = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var log = try CrashLog.initCapacity(fba.allocator(), 4, 64);
    try std.testing.expect(fba.end_index > 0);
    log.deinit(fba.allocator());
    try std.testing.expectEqual(@as(usize, 0), fba.end_index);
}

test "every epoch's prefixes run before any reorder budget is spent" {
    const Ctx = struct {
        first_reorder_at: ?usize = null,
        last_prefix_at: usize = 0,
        calls: usize = 0,
        fail_late_prefix: bool = true,

        fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
            self.calls += 1;
            if (state.is_reorder) {
                if (self.first_reorder_at == null) self.first_reorder_at = self.calls;
                return .ok;
            }
            self.last_prefix_at = self.calls;
            if (self.fail_late_prefix and state.epoch_index == 1 and state.applied_count == 1) {
                return .{ .invariant_failed = "late_prefix_bug" };
            }
            return .ok;
        }
    };

    var log = try CrashLog.initCapacity(std.testing.allocator, 32, 256);
    defer log.deinit(std.testing.allocator);
    for (0..11) |i| try log.recordWrite(1, "wal.log", @intCast(i * 4), "abcd");
    try log.recordFsync(1, "wal.log");
    try log.recordWrite(1, "wal.log", 44, "late");

    var ctx: Ctx = .{};
    const failed = CrashOracle.run(&log, .{ .max_reorder_states = 1024 }, &ctx, Ctx.check);
    try std.testing.expectEqual(CrashOracleStatus.failed, failed.status);
    try std.testing.expectEqualStrings("late_prefix_bug", failed.failure.?.failed_invariant_id.?);
    try std.testing.expectEqual(@as(u32, 1), failed.failure.?.epoch_index);
    try std.testing.expectEqual(@as(usize, 0), failed.reorder_states_checked);

    var clean_ctx: Ctx = .{ .fail_late_prefix = false };
    const exhausted = CrashOracle.run(&log, .{ .max_reorder_states = 1024 }, &clean_ctx, Ctx.check);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, exhausted.status);
    try std.testing.expectEqual(@as(usize, 1024), exhausted.reorder_states_checked);
    try std.testing.expectEqual(@as(u32, 2), exhausted.epochs_checked);
    try std.testing.expect(clean_ctx.last_prefix_at < clean_ctx.first_reorder_at.?);
}

const SyncFault = enum { none, skipped, failed };

fn recordAtomicReplace(log: *CrashLog, file_sync: SyncFault, dir_sync: SyncFault) !void {
    const tmp = @backingInt(TestFileSlot.data_tmp);
    const dir = @backingInt(TestFileSlot.dir_root);
    var record = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 0 };
    record[7] = TestDiskModel.checksum(record[0..7]);
    try log.recordCreateInDir(tmp, dir, "state.tmp");
    try log.recordWrite(tmp, "state.tmp", 0, &record);
    if (file_sync == .failed) try log.recordFsyncFailed(tmp, "state.tmp");
    if (file_sync != .skipped) try log.recordFsync(tmp, "state.tmp");
    try log.recordRename(dir, "state.tmp", dir, "state.bin");
    if (dir_sync == .failed) try log.recordDirFsyncFailed(dir, ".");
    if (dir_sync != .skipped) try log.recordDirFsync(dir, ".");
    try log.recordWrite(@backingInt(TestFileSlot.meta_live), "meta.bin", 0, record[7..]);
    try log.recordFsync(@backingInt(TestFileSlot.meta_live), "meta.bin");
}

test "CrashOracle planted bugs: deleting a sync, or trusting a retry after EIO, leaves a failing crash cut" {
    var ops_storage: [16]CrashOp = undefined;
    var payload_storage: [256]u8 = undefined;
    const Case = struct { file_sync: SyncFault = .none, dir_sync: SyncFault = .none, invariant: ?[]const u8 };
    for ([_]Case{
        .{ .invariant = null },
        .{ .file_sync = .skipped, .invariant = "torn_live_length" },
        .{ .file_sync = .failed, .invariant = "torn_live_length" },
        .{ .dir_sync = .skipped, .invariant = "meta_without_live_data" },
        .{ .dir_sync = .failed, .invariant = "meta_without_live_data" },
    }) |case| {
        for ([_]CrashOracleConfig{ .{}, .{ .atomic_write_bytes = 1 } }) |config| {
            var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
            try recordAtomicReplace(&log, case.file_sync, case.dir_sync);
            const result = CrashOracle.run(&log, config, {}, TestDiskModel.checkAtomicRecovery);
            if (case.invariant) |invariant| {
                try std.testing.expectEqual(CrashOracleStatus.failed, result.status);
                try std.testing.expectEqualStrings(invariant, result.failure.?.failed_invariant_id.?);
            } else {
                try std.testing.expectEqual(CrashOracleStatus.passed, result.status);
            }
        }
    }
}

test "CrashOracle: rewriting the data after a failed fsync makes the next fsync count" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
    try log.recordWrite(1, "wal", 0, "lost");
    try log.recordFsyncFailed(1, "wal");
    try log.recordFsync(1, "wal");
    try log.recordWrite(1, "wal", 0, "kept");
    try log.recordFsync(1, "wal");

    const ops = log.items();
    try std.testing.expectEqual(Disposition.lost, dispositionAt(ops, 0, ops.len));
    try std.testing.expectEqual(Disposition.durable, dispositionAt(ops, 3, ops.len));
    try std.testing.expectEqual(Disposition.pending, dispositionAt(ops, 3, ops.len - 1));
}

const SectorChecker = struct {
    const payload: [600]u8 = @splat(0xab);
    trusts_length: bool,
    lengths: std.StaticBitSet(payload.len + 1) = .empty,

    fn check(self: *SectorChecker, state: *const CrashState) RecoveryOutcome {
        var image: [1200]u8 = @splat(0);
        var end: usize = 0;
        var it = state.visibleOpIterator();
        while (it.next()) |op| {
            if (op.kind != .write) continue;
            const bytes = state.log.payloadOf(op);
            const start: usize = @intCast(op.offset);
            @memcpy(image[start..][0..bytes.len], bytes);
            end = @max(end, start + bytes.len);
            self.lengths.set(bytes.len);
        }
        if (end < 500 + payload.len) return .ok;
        const intact = std.mem.eql(u8, image[500..][0..payload.len], &payload);
        return if (self.trusts_length and !intact) .{ .invariant_failed = "record_torn_inside_a_sector" } else .ok;
    }
};

test "CrashOracle planted bug: recovery that trusts file length instead of a checksum fails on a torn write" {
    var ops_storage: [4]CrashOp = undefined;
    var payload_storage: [1024]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
    try log.recordWrite(1, "wal", 500, &SectorChecker.payload);

    var whole: SectorChecker = .{ .trusts_length = true };
    try std.testing.expect(CrashOracle.run(&log, .{}, &whole, SectorChecker.check).passed());

    var torn: SectorChecker = .{ .trusts_length = true };
    const failed = CrashOracle.run(&log, .{ .atomic_write_bytes = 64 }, &torn, SectorChecker.check);
    try std.testing.expectEqual(CrashOracleStatus.failed, failed.status);
    try std.testing.expectEqual(TornWrite{ .op_index = 0, .kept_start = 12, .kept_end = 600 }, failed.failure.?.torn_write.?);
    var buffer: [1024]u8 = undefined;
    try std.testing.expect(std.mem.endsWith(
        u8,
        try std.fmt.bufPrint(&buffer, "{f}", .{failed}),
        "[torn op=0 kept=12..600] (invariant=record_torn_inside_a_sector)",
    ));
    var writer: std.Io.Writer = .fixed(&buffer);
    try failed.writeJson(&writer);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, writer.buffered(), .{});
    defer parsed.deinit();
    const torn_json = parsed.value.object.get("failure").?.object.get("torn_write").?.object;
    try std.testing.expectEqual(@as(i64, 12), torn_json.get("kept_start").?.integer);

    var checksummed: SectorChecker = .{ .trusts_length = false };
    const sectors = CrashOracle.run(&log, .{ .atomic_write_bytes = 512 }, &checksummed, SectorChecker.check);
    try std.testing.expect(sectors.passed());
    try std.testing.expectEqual(@as(usize, 4), sectors.tear_states_checked);
    for ([_]usize{ 12, 588, 524, 76, 600 }) |len| try std.testing.expect(checksummed.lengths.isSet(len));
    try std.testing.expectEqual(@as(usize, 5), checksummed.lengths.count());
}

test "CrashOracle bounds tears and rejects configurations it cannot honour" {
    var ops_storage: [4]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
    try log.recordWrite(1, "wal", 0, "0123456789");

    const Always = struct {
        fn ok(_: void, _: *const CrashState) RecoveryOutcome {
            return .ok;
        }

        fn step(_: void, _: u32, _: trace.TraceStep(SbppCrashAction)) !sbpp_wire.StepResultPayload {
            return .{ .outcome = .ok, .observable_digest = 0 };
        }
    };
    const cut = CrashOracle.run(&log, .{ .atomic_write_bytes = 1, .max_tear_states = 5 }, {}, Always.ok);
    try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, cut.status);
    try std.testing.expectEqual(@as(usize, 5), cut.tear_states_checked);
    for ([_]u16{ 0, 3, 1024 }) |unit| {
        const invalid = CrashOracle.run(&log, .{ .atomic_write_bytes = unit }, {}, Always.ok);
        try std.testing.expectEqualStrings("invalid_atomic_write_bytes", invalid.failure.?.error_code.?);
    }
    const wire = CrashOracle.runSbpp(&log, .{ .atomic_write_bytes = 8 }, {}, Always.step);
    try std.testing.expectEqualStrings("sbpp_torn_writes_unsupported", wire.failure.?.error_code.?);
}

const WritePairProbe = struct {
    seen: [2][2][2]bool = @splat(@splat(@splat(false))),
    fails_on_torn_second_alone: bool = false,

    fn check(self: *WritePairProbe, state: *const CrashState) RecoveryOutcome {
        var first = false;
        var second = false;
        var it = state.visibleOpIterator();
        while (it.next()) |op| {
            if (op.kind != .write) continue;
            if (op.tag == 1) first = true else second = true;
        }
        self.seen[@intFromBool(state.epoch_index > 0)][@intFromBool(first)][@intFromBool(second)] = true;
        if (self.fails_on_torn_second_alone and state.torn_write != null and second and !first) {
            return .{ .invariant_failed = "torn_second_without_first" };
        }
        return .ok;
    }
};

test "CrashOracle planted bug: a write lost to a failed fsync never comes back, but the cuts before the failure stay" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    for ([_]bool{ true, false }) |reorders| {
        var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
        try log.recordWriteTagged(1, "wal", 0, "A", 1);
        try log.recordFsyncFailed(1, "wal");
        try log.recordFsync(1, "wal");
        try log.recordWriteTagged(1, "wal", 1, "B", 2);

        var probe: WritePairProbe = .{};
        try std.testing.expect(CrashOracle.run(&log, .{ .enable_reorders = reorders }, &probe, WritePairProbe.check).passed());
        try std.testing.expectEqual([2][2]bool{ .{ true, false }, .{ true, false } }, probe.seen[0]);
        try std.testing.expectEqual([2][2]bool{ .{ true, true }, .{ false, false } }, probe.seen[1]);
    }
}

test "CrashOracle planted bug: durableOps leaves out writes that were lost or never synced" {
    var ops_storage: [8]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
    try log.recordWriteTagged(1, "wal", 0, "lost", 1);
    try log.recordWriteTagged(2, "other", 0, "pending", 2);
    try log.recordFsyncFailed(1, "wal");
    try log.recordFsync(1, "wal");
    try log.recordWriteTagged(1, "wal", 0, "kept", 3);
    try log.recordFsync(1, "wal");

    const Probe = struct {
        last_tags: [4]u32 = @splat(0),
        last_writes: usize = 0,

        fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
            self.last_writes = 0;
            var count: usize = 0;
            var it = state.durableOps();
            while (it.next()) |op| {
                count += 1;
                if (op.kind != .write) continue;
                self.last_tags[self.last_writes] = op.tag;
                self.last_writes += 1;
            }
            return if (count == state.durable_count) .ok else .{ .invariant_failed = "durable_count_mismatch" };
        }
    };
    var probe: Probe = .{};
    try std.testing.expect(CrashOracle.run(&log, .{ .enable_reorders = false }, &probe, Probe.check).passed());
    try std.testing.expectEqualSlices(u32, &.{3}, probe.last_tags[0..probe.last_writes]);
}

test "CrashOracle: a rename is lost when either directory sync fails, and durable only when both succeed" {
    var ops_storage: [4]CrashOp = undefined;
    const Case = struct { source: ?bool, destination: ?bool, expected: Disposition };
    for ([_]Case{
        .{ .source = true, .destination = true, .expected = .durable },
        .{ .source = true, .destination = null, .expected = .pending },
        .{ .source = null, .destination = true, .expected = .pending },
        .{ .source = true, .destination = false, .expected = .lost },
        .{ .source = false, .destination = true, .expected = .lost },
    }) |case| {
        var log = CrashLog.initBuffer(&ops_storage, &.{});
        try log.recordRename(1, "a", 2, "b");
        for ([_]?bool{ case.source, case.destination }, 1..) |synced, dir| {
            const ok = synced orelse continue;
            if (ok) try log.recordDirFsync(dir, ".") else try log.recordDirFsyncFailed(dir, ".");
        }
        try std.testing.expectEqual(case.expected, dispositionAt(log.items(), 0, log.len()));
    }
}

test "CrashOracle planted bug: a torn write that reaches disk before an earlier write is checked" {
    var ops_storage: [4]CrashOp = undefined;
    var payload_storage: [64]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
    try log.recordWriteTagged(1, "a", 0, "A", 1);
    try log.recordWriteTagged(2, "b", 0, "BBBB", 2);

    var planted: WritePairProbe = .{ .fails_on_torn_second_alone = true };
    const failed = CrashOracle.run(&log, .{ .atomic_write_bytes = 1 }, &planted, WritePairProbe.check);
    try std.testing.expectEqual(CrashOracleStatus.failed, failed.status);
    try std.testing.expectEqualStrings("torn_second_without_first", failed.failure.?.failed_invariant_id.?);
    try std.testing.expect(failed.failure.?.is_reorder);
    try std.testing.expectEqualSlices(usize, &.{1}, failed.failure.?.appliedOps());

    var probe: WritePairProbe = .{};
    const full = CrashOracle.run(&log, .{ .atomic_write_bytes = 1 }, &probe, WritePairProbe.check);
    try std.testing.expect(full.passed());
    try std.testing.expectEqual(@as(usize, 16), full.states_checked);
    try std.testing.expectEqual(@as(usize, 12), full.tear_states_checked);
    try std.testing.expectEqual(@as(usize, 7), full.reorder_states_checked);

    for ([_]CrashOracleConfig{
        .{ .atomic_write_bytes = 1, .max_states = 15 },
        .{ .atomic_write_bytes = 1, .max_tear_states = 11 },
        .{ .atomic_write_bytes = 1, .max_reorder_states = 6 },
    }) |config| {
        const cut = CrashOracle.run(&log, config, &probe, WritePairProbe.check);
        try std.testing.expectEqual(CrashOracleStatus.budget_exhausted, cut.status);
        try std.testing.expectEqual(@as(usize, 15), cut.states_checked);
    }

    const in_order = CrashOracle.run(&log, .{ .atomic_write_bytes = 1, .enable_reorders = false }, &probe, WritePairProbe.check);
    try std.testing.expect(in_order.passed());
    try std.testing.expectEqual(@as(usize, 9), in_order.states_checked);
}

test "CrashOracle rejects write and payload ranges that would overflow while tearing" {
    var ops_storage: [2]CrashOp = undefined;
    var payload_storage: [16]u8 = undefined;
    const max_offset = std.math.maxInt(u64);
    const Case = struct { offset: u64 = 0, payload_offset: ?u32 = null, error_code: ?[]const u8 };
    for ([_]Case{
        .{ .offset = max_offset - 4, .error_code = null },
        .{ .offset = max_offset - 3, .error_code = "crash_log_write_range_overflow" },
        .{ .offset = max_offset, .error_code = "crash_log_write_range_overflow" },
        .{ .payload_offset = std.math.maxInt(u32) - 4, .error_code = null },
        .{ .payload_offset = std.math.maxInt(u32) - 3, .error_code = "crash_log_payload_range_overflow" },
    }) |case| {
        var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
        try log.recordWrite(1, "wal", case.offset, "data");
        if (case.payload_offset) |payload_offset| ops_storage[0].payload_offset = payload_offset;
        var probe: WritePairProbe = .{};
        const result = CrashOracle.run(&log, .{ .atomic_write_bytes = 1 }, &probe, WritePairProbe.check);
        if (case.error_code) |error_code| {
            try std.testing.expectEqual(CrashOracleStatus.failed, result.status);
            try std.testing.expectEqualStrings(error_code, result.failure.?.error_code.?);
            try std.testing.expectEqual(@as(usize, 0), result.states_checked);
        } else {
            try std.testing.expect(result.passed());
        }
    }
}

test "both SBPP recovery conversions refuse a torn state instead of dropping the tear" {
    var ops_storage: [2]CrashOp = undefined;
    var payload_storage: [16]u8 = undefined;
    var log = CrashLog.initBuffer(&ops_storage, &payload_storage);
    try log.recordWrite(1, "wal", 0, "data");

    const Converter = struct {
        whole: usize = 0,
        torn: usize = 0,

        fn check(self: *@This(), state: *const CrashState) RecoveryOutcome {
            self.convert(state) catch return .{ .invariant_failed = "wrong_conversion" };
            return .ok;
        }

        fn convert(self: *@This(), state: *const CrashState) !void {
            var buf: [256]u8 = undefined;
            if (state.torn_write == null) {
                self.whole += 1;
                const step = try makeSbppRecoveryStep(state);
                const decoded = try sbpp_wire.decodeStepPayload(SbppCrashAction, try encodeSbppRecoveryStepInto(3, state, &buf));
                return std.testing.expectEqual(step.action, decoded.step.action);
            }
            self.torn += 1;
            try std.testing.expectError(error.TornWriteUnsupported, makeSbppRecoveryStep(state));
            try std.testing.expectError(error.TornWriteUnsupported, encodeSbppRecoveryStepInto(3, state, &buf));
        }
    };
    var converter: Converter = .{};
    try std.testing.expect(CrashOracle.run(&log, .{ .atomic_write_bytes = 1 }, &converter, Converter.check).passed());
    try std.testing.expectEqual(@as(usize, 2), converter.whole);
    try std.testing.expectEqual(@as(usize, 6), converter.torn);
}
