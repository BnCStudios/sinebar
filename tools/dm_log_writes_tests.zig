const std = @import("std");
const builtin = @import("builtin");

const script = @embedFile("dm-log-writes-replay.sh");
const magic: u64 = 0x6a736677736872;
const sector_size = 512;
const header_len = 32;

const Flags = packed struct(u64) {
    FLUSH: bool = false,
    FUA: bool = false,
    DISCARD: bool = false,
    MARK: bool = false,
    METADATA: bool = false,
    unknown: u59 = 0,
};

const Entry = struct {
    sector: u64,
    nr_sectors: u64,
    flags: Flags,

    fn dataSectors(self: Entry) u64 {
        return if (self.flags.DISCARD) 0 else self.nr_sectors;
    }
};

const ParseError = error{ BadIndex, BadNumber, BadFlags, BadHeader, Truncated, OutOfMemory };

fn parseFlags(text: []const u8) ParseError!Flags {
    var flags: Flags = .{};
    if (std.mem.eql(u8, text, "NONE")) return flags;
    var names = std.mem.splitScalar(u8, text, '|');
    next: while (names.next()) |name| {
        inline for (.{ "FLUSH", "FUA", "DISCARD", "MARK", "METADATA" }) |known| {
            if (std.mem.eql(u8, name, known)) {
                if (@field(flags, known)) return error.BadFlags;
                @field(flags, known) = true;
                continue :next;
            }
        }
        return error.BadFlags;
    }
    return flags;
}

fn parseText(arena: std.mem.Allocator, text: []const u8) ParseError![]Entry {
    var entries: std.ArrayList(Entry) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const index = fields.next() orelse continue;
        if (index[0] == '#') continue;
        const parsed = std.fmt.parseInt(u64, index, 10) catch return error.BadIndex;
        if (parsed != entries.items.len) return error.BadIndex;
        const sector = std.fmt.parseInt(u64, fields.next() orelse "", 10) catch return error.BadNumber;
        const count = std.fmt.parseInt(u64, fields.next() orelse "", 10) catch return error.BadNumber;
        const flags = try parseFlags(fields.next() orelse "");
        if (fields.next() != null and !flags.MARK) return error.BadFlags;
        try entries.append(arena, .{ .sector = sector, .nr_sectors = count, .flags = flags });
    }
    return entries.items;
}

fn parseBinary(arena: std.mem.Allocator, image: []const u8) ParseError![]Entry {
    if (image.len < sector_size) return error.Truncated;
    if (std.mem.readInt(u64, image[0..8], .little) != magic or
        std.mem.readInt(u64, image[8..16], .little) != 1 or
        std.mem.readInt(u32, image[24..28], .little) != sector_size) return error.BadHeader;
    const entries = try arena.alloc(Entry, @intCast(std.mem.readInt(u64, image[16..24], .little)));
    var at: usize = sector_size;
    for (entries) |*entry| {
        if (image.len - at < sector_size) return error.Truncated;
        const header = image[at..][0..header_len];
        entry.* = .{
            .sector = std.mem.readInt(u64, header[0..8], .little),
            .nr_sectors = std.mem.readInt(u64, header[8..16], .little),
            .flags = @bitCast(std.mem.readInt(u64, header[16..24], .little)),
        };
        if (entry.flags.unknown != 0) return error.BadFlags;
        if (entry.flags.MARK and std.mem.readInt(u64, header[24..32], .little) > sector_size - header_len) return error.BadHeader;
        at += sector_size;
        if (entry.dataSectors() > (image.len - at) / sector_size) return error.Truncated;
        at += @intCast(entry.dataSectors() * sector_size);
    }
    return entries;
}

fn encodeBinary(arena: std.mem.Allocator, entries: []const Entry) ![]u8 {
    var image: std.ArrayList(u8) = .empty;
    const super = try image.addManyAsArray(arena, sector_size);
    @memset(super, 0);
    std.mem.writeInt(u64, super[0..8], magic, .little);
    std.mem.writeInt(u64, super[8..16], 1, .little);
    std.mem.writeInt(u64, super[16..24], entries.len, .little);
    std.mem.writeInt(u32, super[24..28], sector_size, .little);
    for (entries, 0..) |entry, index| {
        const header = try image.addManyAsArray(arena, sector_size);
        @memset(header, 0);
        std.mem.writeInt(u64, header[0..8], entry.sector, .little);
        std.mem.writeInt(u64, header[8..16], entry.nr_sectors, .little);
        std.mem.writeInt(u64, header[16..24], @bitCast(entry.flags), .little);
        try image.appendNTimes(arena, fillByte(index), @intCast(entry.dataSectors() * sector_size));
    }
    return image.items;
}

fn fillByte(index: usize) u8 {
    return 'a' + @as(u8, @intCast(index));
}

fn renderPlan(arena: std.mem.Allocator, entries: []const Entry) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    var points: usize = 0;
    for (entries, 1..) |entry, count| {
        if (!entry.flags.FLUSH and !entry.flags.FUA) continue;
        points += 1;
        const kind = if (!entry.flags.FUA) "FLUSH" else if (!entry.flags.FLUSH) "FUA" else "FLUSH|FUA";
        try out.writer.print("point={d} entries={d} kind={s}\n", .{ points, count, kind });
    }
    try out.writer.print("points={d} entries={d}\n", .{ points, entries.len });
    return out.written();
}

const sample_text =
    \\# ext4 journal commit, a trim, then a checkpoint
    \\0 0 2 METADATA
    \\1 2 1 NONE
    \\2 0 0 FLUSH
    \\
    \\3 3 1 FUA|METADATA
    \\4 0 1 DISCARD
    \\5 0 0 MARK after commit
    \\6 1 1 FLUSH|FUA
    \\7 2 2 NONE
;

const sample_plan =
    \\point=1 entries=3 kind=FLUSH
    \\point=2 entries=4 kind=FUA
    \\point=3 entries=7 kind=FLUSH|FUA
    \\points=3 entries=8
    \\
;

const bad_text = [_]struct { text: []const u8, err: ParseError }{
    .{ .text = "1 0 0 FLUSH", .err = error.BadIndex },
    .{ .text = "0 0 0 FLUSH\n0 0 0 FUA", .err = error.BadIndex },
    .{ .text = "0 0 0 FLUSH\n2 0 0 FUA", .err = error.BadIndex },
    .{ .text = "0 x 0 FLUSH", .err = error.BadNumber },
    .{ .text = "0 0 -1 FLUSH", .err = error.BadNumber },
    .{ .text = "0 0 0", .err = error.BadFlags },
    .{ .text = "0 0 0 SYNC", .err = error.BadFlags },
    .{ .text = "0 0 0 FLUSH|", .err = error.BadFlags },
    .{ .text = "0 0 0 FUA|FUA", .err = error.BadFlags },
    .{ .text = "0 0 0 FLUSH name", .err = error.BadFlags },
};

const Harness = struct {
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,

    fn init() !Harness {
        var self: Harness = .{ .tmp = std.testing.tmpDir(.{}), .arena = .init(std.testing.allocator) };
        errdefer self.deinit();
        try self.write("replay.sh", script);
        try self.tmp.dir.createDirPath(std.testing.io, "bin");
        try self.write("bin/losetup", "#!/usr/bin/env bash\n");
        return self;
    }

    fn deinit(self: *Harness) void {
        self.arena.deinit();
        self.tmp.cleanup();
    }

    fn write(self: *Harness, name: []const u8, data: []const u8) !void {
        try self.tmp.dir.writeFile(std.testing.io, .{
            .sub_path = name,
            .data = data,
            .flags = .{ .permissions = .executable_file },
        });
    }

    fn read(self: *Harness, name: []const u8) ![]const u8 {
        return self.tmp.dir.readFileAlloc(std.testing.io, name, self.arena.allocator(), .unlimited);
    }

    fn run(self: *Harness, args: []const []const u8) !std.process.RunResult {
        const alloc = self.arena.allocator();
        const start = "PATH=\"$PWD/bin:$PATH\" exec bash replay.sh \"$@\"";
        const argv = try std.mem.concat(alloc, []const u8, &.{ &.{ "bash", "-c", start, "replay" }, args });
        return std.process.run(alloc, std.testing.io, .{ .argv = argv, .cwd = .{ .dir = self.tmp.dir } });
    }

    fn expectRun(self: *Harness, args: []const []const u8, code: u8, stdout: []const u8, stderr: []const u8) !void {
        const result = try self.run(args);
        errdefer std.debug.print("stderr: {s}\n", .{result.stderr});
        try std.testing.expectEqualStrings(stdout, result.stdout);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = code }, result.term);
        try std.testing.expect(std.mem.indexOf(u8, result.stderr, stderr) != null);
        if (stderr.len == 0) try std.testing.expectEqualStrings("", result.stderr);
    }
};

test "dm-log-writes text and binary logs parse to the same ordered replay points" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const entries = try parseText(arena, sample_text);
    try std.testing.expectEqualStrings(sample_plan, try renderPlan(arena, entries));
    const image = try encodeBinary(arena, entries);
    try std.testing.expectEqualSlices(Entry, entries, try parseBinary(arena, image));
    try std.testing.expectError(error.Truncated, parseBinary(arena, image[0 .. image.len - sector_size]));
}

test "dm-log-writes parser rejects out-of-order and malformed entries" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    for (bad_text) |case| {
        try std.testing.expectError(case.err, parseText(arena_state.allocator(), case.text));
    }
}

test "dm-log-writes script dry run lists the parser's replay points and rejects bad logs without root" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    const image = try encodeBinary(arena, try parseText(arena, sample_text));

    try harness.write("log", sample_text);
    try harness.expectRun(&.{"log"}, 0, sample_plan, "");
    try harness.write("log", image);
    try harness.expectRun(&.{"log"}, 0, sample_plan, "");
    try std.testing.expectEqualSlices(u8, image, try harness.read("log"));

    for (bad_text) |case| {
        try harness.write("log", case.text);
        const result = try harness.run(&.{"log"});
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, result.term);
    }
    try harness.write("log", image[0 .. image.len - sector_size]);
    const cut = try harness.run(&.{"log"});
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, cut.term);
    try std.testing.expect(std.mem.indexOf(u8, cut.stderr, "entry 7: log is truncated") != null);

    image[sector_size + 16] |= 32;
    try harness.write("log", image);
    try harness.expectRun(&.{"log"}, 1, "", "entry 0: unknown flags");
}

test "dm-log-writes script replays an image and checks the target at every replay point" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    try harness.write("log", try encodeBinary(arena, try parseText(arena, sample_text)));
    try harness.write("check", "#!/usr/bin/env bash\ncp -- \"$1\" \"at-$2\" && [ \"$2\" != \"$(cat stop)\" ]\n");
    const args = [_][]const u8{ "--execute", "--target", "target", "--check", "./check", "log" };
    const blank: [4 * sector_size]u8 = @splat('.');

    try harness.write("stop", "none");
    try harness.write("target", &blank);
    try harness.expectRun(&args, 0, sample_plan, "");
    for ([_]struct { []const u8, *const [4]u8 }{
        .{ "at-3", "aab." },
        .{ "at-4", "aabd" },
        .{ "at-7", "\x00gbd" },
        .{ "target", "\x00ghh" },
    }) |expected| {
        const actual = try harness.read(expected[0]);
        try std.testing.expectEqual(blank.len, actual.len);
        for (expected[1], 0..) |byte, sector| {
            try std.testing.expect(std.mem.allEqual(u8, actual[sector * sector_size ..][0..sector_size], byte));
        }
    }

    try harness.write("stop", "4");
    try harness.write("target", &blank);
    const two_points = sample_plan[0..std.mem.indexOf(u8, sample_plan, "point=3").?];
    try harness.expectRun(&args, 1, two_points, "check failed after 4 entries");

    try harness.write("target", blank[0..sector_size]);
    try harness.expectRun(&args, 1, "", "entry 0: write past the end of target");
    try std.testing.expectEqualSlices(u8, blank[0..sector_size], try harness.read("target"));
}

test "dm-log-writes script refuses unsafe or empty executions" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    const image = try encodeBinary(arena, try parseText(arena, sample_text));
    try harness.write("log", image);
    try harness.write("target", "untouched");
    try harness.expectRun(&.{ "--target", "target", "log" }, 2, "", "need --execute");
    try harness.expectRun(&.{ "--execute", "--target", "target", "log" }, 2, "", "needs --target and --check");
    try harness.expectRun(&.{ "--execute", "--target", "log", "--check", "true", "log" }, 1, "", "log and target are the same");
    try std.testing.expectEqualSlices(u8, image, try harness.read("log"));
    try harness.write("log", sample_text);
    try harness.expectRun(&.{ "--execute", "--target", "target", "--check", "true", "log" }, 1, "", "a text log holds no data");
    try harness.write("log", try encodeBinary(arena, &.{}));
    try harness.expectRun(&.{ "--execute", "--target", "target", "--check", "true", "log" }, 1, "", "nothing was checked");
    try std.testing.expectEqualStrings("untouched", try harness.read("target"));
}

const execute_args = [_][]const u8{ "--execute", "--target", "target", "--check", "./check", "log" };
const blank_target: [4 * sector_size]u8 = @splat('.');

test "dm-log-writes script refuses a symbolic link target" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    try harness.write("log", try encodeBinary(arena, try parseText(arena, sample_text)));
    try harness.write("check", "#!/usr/bin/env bash\ntouch checked\n");
    try harness.write("image", &blank_target);
    try harness.tmp.dir.symLink(std.testing.io, "image", "target", .{});
    try harness.expectRun(&execute_args, 1, "", "target is a symbolic link");
    try std.testing.expectEqualSlices(u8, &blank_target, try harness.read("image"));
    try std.testing.expectError(error.FileNotFound, harness.read("checked"));
}

test "dm-log-writes script never writes to the log when the target path is swapped" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_][]const u8{ "ln -s log target", "ln log target" }) |link| {
        var harness: Harness = try .init();
        defer harness.deinit();
        const arena = harness.arena.allocator();
        const image = try encodeBinary(arena, try parseText(arena, sample_text));
        const first_point = sample_plan[0..std.mem.indexOf(u8, sample_plan, "point=2").?];

        try harness.write("log", image);
        try harness.write("target", &blank_target);
        try harness.write("check", try std.fmt.allocPrint(arena, "#!/usr/bin/env bash\nmv target moved && {s}\n", .{link}));
        try harness.expectRun(&execute_args, 1, first_point, "target path changed");
        try std.testing.expectEqualSlices(u8, image, try harness.read("log"));

        try harness.tmp.dir.deleteFile(std.testing.io, "target");
        try harness.tmp.dir.deleteFile(std.testing.io, "moved");
        try harness.write("target", &blank_target);
        try harness.write("check", "#!/usr/bin/env bash\ntouch checked\n");
        try harness.tmp.dir.createDirPath(std.testing.io, "bin");
        try harness.write("bin/dd", try std.fmt.allocPrint(arena,
            \\#!/usr/bin/env bash
            \\if [[ "$*" == *of=* && ! -e moved ]]; then mv target moved && {s}; fi
            \\PATH=${{PATH#*:}}
            \\exec dd "$@"
            \\
        , .{link}));
        try harness.expectRun(&execute_args, 1, first_point, "target path changed");
        try std.testing.expectEqualSlices(u8, image, try harness.read("log"));
        try std.testing.expectError(error.FileNotFound, harness.read("checked"));
        const moved = try harness.read("moved");
        try std.testing.expectEqual(blank_target.len, moved.len);
        for ("aab.", 0..) |byte, sector| {
            try std.testing.expect(std.mem.allEqual(u8, moved[sector * sector_size ..][0..sector_size], byte));
        }
    }
}

test "dm-log-writes script refuses a hard link to the log or to a loop device's image" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    const image = try encodeBinary(arena, try parseText(arena, sample_text));
    try harness.write("log", image);
    try harness.write("check", "#!/usr/bin/env bash\ntouch checked\n");
    try harness.tmp.dir.hardLink("log", harness.tmp.dir, "target", std.testing.io, .{});
    try harness.expectRun(&execute_args, 1, "", "log and target are the same or share storage");
    try std.testing.expectEqualSlices(u8, image, try harness.read("log"));

    try harness.tmp.dir.deleteFile(std.testing.io, "target");
    try harness.write("disk image", &blank_target);
    try harness.tmp.dir.hardLink("disk image", harness.tmp.dir, "target", std.testing.io, .{});
    try harness.write("bin/losetup", fake_losetup ++ "row 'disk image' \"$PWD/disk image\"\n");
    try harness.expectRun(&execute_args, 1, "", "target is attached to a loop device");
    try std.testing.expectEqualSlices(u8, &blank_target, try harness.read("disk image"));
    try std.testing.expectError(error.FileNotFound, harness.read("checked"));
}

const fake_losetup =
    \\#!/usr/bin/env bash
    \\row() {
    \\  read -r dev ino <<< "$(stat -c '%d %i' "$1")"
    \\  major=$((dev >> 8 & 0xfff | dev >> 32 & ~0xfff))
    \\  minor=$((dev & 0xff | dev >> 12 & 0xffffff00))
    \\  printf '/dev/loop-test %d:%d %d %s\n' "$major" "$minor" "$ino" "${2// /\\x20}"
    \\}
    \\
;

test "dm-log-writes script refuses to execute when a loop device's backing is unknown" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    try harness.write("log", try encodeBinary(arena, try parseText(arena, sample_text)));
    try harness.write("check", "#!/usr/bin/env bash\ntouch checked\n");
    try harness.write("target", &blank_target);
    try harness.write("other image", "");
    for ([_]struct { []const u8, []const u8 }{
        .{ "printf '/dev/loop-test   %s\\n' \"$PWD/log\"\n", "cannot identify the backing file" },
        .{ "printf '/dev/loop-test 7:1  %s\\n' \"$PWD/log\"\n", "cannot identify the backing file" },
        .{ "printf '/dev/loop-test  12 %s\\n' \"$PWD/log\"\n", "cannot identify the backing file" },
        .{ "printf '/dev/loop-test 0:5 12 /dev/loop-gone\\\\x20(deleted)\\n'\n", "cannot resolve the backing path" },
        .{ "row 'other image' \"$PWD/check\"\n", "cannot resolve the backing path" },
        .{ "row 'other image' \"$PWD/other image\"\nprintf '/dev/loop-next   /hidden\\n'\n", "cannot identify the backing file" },
    }) |case| {
        try harness.write("bin/losetup", try std.mem.concat(arena, u8, &.{ fake_losetup, case[0] }));
        try harness.expectRun(&execute_args, 1, "", case[1]);
        try std.testing.expectEqualSlices(u8, &blank_target, try harness.read("target"));
        try std.testing.expectError(error.FileNotFound, harness.read("checked"));
    }
    try harness.expectRun(&.{"log"}, 0, sample_plan, "");

    try harness.write("bin/losetup", fake_losetup ++ "row 'other image' \"$PWD/other image\"\n");
    try harness.expectRun(&execute_args, 0, sample_plan, "");
}

test "dm-log-writes script and parser reject mark data that does not fit in its sector" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const image = try encodeBinary(arena_state.allocator(), &.{
        .{ .sector = 0, .nr_sectors = 1, .flags = .{ .FUA = true } },
        .{ .sector = 0, .nr_sectors = 0, .flags = .{ .MARK = true } },
    });
    const data_len = image[image.len - sector_size + 24 ..][0..8];
    const plan = "point=1 entries=1 kind=FUA\n";
    for ([_]struct { u64, bool }{
        .{ 0, true },
        .{ 480, true },
        .{ 481, false },
        .{ std.math.maxInt(u64), false },
    }) |case| {
        std.mem.writeInt(u64, data_len, case[0], .little);
        if (case[1]) {
            _ = try parseBinary(arena_state.allocator(), image);
        } else {
            try std.testing.expectError(error.BadHeader, parseBinary(arena_state.allocator(), image));
        }
        if (builtin.os.tag != .linux) continue;
        var harness: Harness = try .init();
        defer harness.deinit();
        try harness.write("log", image);
        try harness.write("target", &blank_target);
        try harness.write("check", "#!/usr/bin/env bash\ntouch checked\n");
        if (case[1]) {
            try harness.expectRun(&.{"log"}, 0, plan ++ "points=1 entries=2\n", "");
            try harness.expectRun(&execute_args, 0, plan ++ "points=1 entries=2\n", "");
        } else {
            const message = "entry 1: mark data does not fit in its sector";
            try harness.expectRun(&.{"log"}, 1, plan, message);
            try harness.expectRun(&execute_args, 1, "", message);
            try std.testing.expectEqualSlices(u8, &blank_target, try harness.read("target"));
            try std.testing.expectError(error.FileNotFound, harness.read("checked"));
        }
    }
}

test "dm-log-writes script checks the whole log before it writes to the target" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var harness: Harness = try .init();
    defer harness.deinit();
    const arena = harness.arena.allocator();
    const image = try encodeBinary(arena, try parseText(arena, sample_text));
    const unknown_flag = try arena.dupe(u8, image);
    unknown_flag[image.len - 3 * sector_size + 16] |= 32;
    const write: Entry = .{ .sector = 0, .nr_sectors = 1, .flags = .{ .FUA = true } };

    try harness.write("check", "#!/usr/bin/env bash\ntouch checked\n");
    try harness.write("target", &blank_target);
    for ([_]struct { []const u8, []const u8 }{
        .{ "", "a text log holds no data" },
        .{ image[0..8], "unsupported log version" },
        .{ image[0..24], "bad sector size" },
        .{ image[0..sector_size], "entry 0: log is truncated" },
        .{ image[0 .. image.len - 3 * sector_size], "entry 7: log is truncated" },
        .{ image[0 .. image.len - 1], "entry 7: log is truncated" },
        .{ unknown_flag, "entry 7: unknown flags" },
        .{ try encodeBinary(arena, &.{ write, .{ .sector = 3, .nr_sectors = 2, .flags = .{} } }), "entry 1: write past the end" },
        .{ try encodeBinary(arena, &.{ write, .{ .sector = 4, .nr_sectors = 1, .flags = .{ .DISCARD = true } } }), "entry 1: write past the end" },
        .{ try encodeBinary(arena, &.{ write, .{ .sector = std.math.maxInt(u64), .nr_sectors = 1, .flags = .{} } }), "entry 1: sector out of range" },
        .{ try encodeBinary(arena, &.{.{ .sector = 0, .nr_sectors = 1, .flags = .{} }}), "nothing was checked" },
    }) |case| {
        try harness.write("log", case[0]);
        try harness.expectRun(&execute_args, 1, "", case[1]);
        try std.testing.expectEqualSlices(u8, &blank_target, try harness.read("target"));
        try std.testing.expectError(error.FileNotFound, harness.read("checked"));
    }
}
