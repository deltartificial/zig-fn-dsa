//! Verification of many independent signatures, on the calling thread or across threads.
//! Every result equals the one `VerifyingKey.verify` gives for the same item alone.

const std = @import("std");
const builtin = @import("builtin");
const params = @import("params.zig");
const hash = @import("hash.zig");
const verify = @import("verify.zig");

const assert = std.debug.assert;
const VerifyingKey = verify.VerifyingKey;

pub const workers_max: u32 = 64;
pub const default_inline_threshold: usize = 8;
const worker_stack_size: usize = 1 << 20;
const chunks_per_worker: usize = 4;
const items_per_worker_min: usize = 4;
const chunk_size_max: usize = 64;

pub const Key = union(enum) {
    encoded: []const u8,
    decoded: *const VerifyingKey,
};

pub const Item = struct {
    verifying_key: Key,
    signature: []const u8,
    context: []const u8,
    id: hash.HashIdentifier,
    message: []const u8,
};

pub const Status = enum(u8) {
    valid,
    invalid_signature,
    invalid_key,
    context_too_long,
    invalid_external_mu,
};

pub const Options = struct {
    /// 0 for one worker per logical CPU. At most `workers_max` and one per 4 items; the calling
    /// thread is one of them.
    workers: u32 = 0,
    /// Batches with fewer items run on the calling thread only.
    inline_threshold: usize = default_inline_threshold,
};

pub fn verifyItem(item: *const Item) Status {
    var prepared: Prepared = undefined;
    const status = prepared.init(item);
    return if (status == .valid) prepared.check(item.signature) else status;
}

/// An item up to its signature: the key decoded and mu computed.
const Prepared = struct {
    key: *const VerifyingKey,
    storage: VerifyingKey,
    mu: [params.mu_size]u8,

    /// `.valid` when only the signature is left to check, else the status of the item.
    fn init(self: *Prepared, item: *const Item) Status {
        switch (item.verifying_key) {
            .decoded => |key| self.key = key,
            .encoded => |bytes| {
                self.storage = VerifyingKey.decode(bytes) catch return .invalid_key;
                self.key = &self.storage;
            },
        }
        assert(self.key.logn >= params.logn_min and self.key.logn <= params.logn_max);
        self.key.messageMu(item.context, item.id, item.message, &self.mu) catch |err| return switch (err) {
            error.ContextTooLong => .context_too_long,
            error.InvalidExternalMu => .invalid_external_mu,
            error.InvalidKey => .invalid_key,
        };
        return .valid;
    }

    fn check(self: *const Prepared, signature: []const u8) Status {
        return signatureStatus(self.key.verifyMu(signature, &self.mu));
    }
};

fn signatureStatus(valid: bool) Status {
    return if (valid) .valid else .invalid_signature;
}

/// `verifyItem` of two items, the two messages hashed to points together.
fn verifyPair(items: *const [2]Item) [2]Status {
    var prepared: [2]Prepared = undefined;
    var statuses: [2]Status = undefined;
    for (&prepared, items, &statuses) |*one, *item, *status| status.* = one.init(item);
    if (statuses[0] != .valid or statuses[1] != .valid) {
        for (&prepared, items, &statuses) |*one, *item, *status| {
            if (status.* == .valid) status.* = one.check(item.signature);
        }
        return statuses;
    }
    const valid = verify.verifyMuPair(
        .{ prepared[0].key, prepared[1].key },
        .{ items[0].signature, items[1].signature },
        .{ &prepared[0].mu, &prepared[1].mu },
    );
    return .{ signatureStatus(valid[0]), signatureStatus(valid[1]) };
}

/// `results[index]` for every index in `start..end`, on the calling thread.
pub fn verifyRange(items: []const Item, results: []bool, start: usize, end: usize) void {
    assert(items.len == results.len);
    assert(start <= end and end <= items.len);
    verifyEach(bool, items[start..end], results[start..end]);
}

pub fn verifyRangeStatus(items: []const Item, statuses: []Status, start: usize, end: usize) void {
    assert(items.len == statuses.len);
    assert(start <= end and end <= items.len);
    verifyEach(Status, items[start..end], statuses[start..end]);
}

/// Two items at a time where the CPU hashes a pair in the time of one, then what is left.
fn verifyEach(comptime Result: type, items: []const Item, results: []Result) void {
    assert(items.len == results.len);
    const paired = if (hash.hashes_pairs) items.len - items.len % 2 else 0;
    var index: usize = 0;
    while (index < paired) : (index += 2) {
        const statuses = verifyPair(items[index..][0..2]);
        for (statuses, results[index..][0..2]) |status, *result| result.* = resultOf(Result, status);
    }
    for (items[paired..], results[paired..]) |*item, *result| result.* = resultOf(Result, verifyItem(item));
}

fn resultOf(comptime Result: type, status: Status) Result {
    return if (Result == bool) status == .valid else status;
}

/// Blocks until every item is verified. An item that fails to decode or verify is `false`.
pub fn verifyBatch(items: []const Item, results: []bool, options: Options) void {
    assert(items.len == results.len);
    const task: BoolTask = .{ .items = items, .results = results };
    forEachRange(task, items.len, options);
}

pub fn verifyBatchStatus(items: []const Item, statuses: []Status, options: Options) void {
    assert(items.len == statuses.len);
    const task: StatusTask = .{ .items = items, .statuses = statuses };
    forEachRange(task, items.len, options);
}

const BoolTask = struct {
    items: []const Item,
    results: []bool,

    pub fn process(self: BoolTask, start: usize, end: usize) void {
        verifyRange(self.items, self.results, start, end);
    }
};

const StatusTask = struct {
    items: []const Item,
    statuses: []Status,

    pub fn process(self: StatusTask, start: usize, end: usize) void {
        verifyRangeStatus(self.items, self.statuses, start, end);
    }
};

/// Workers `forEachRange` uses for `count` items: 1 means the calling thread alone.
pub fn workerCount(count: usize, options: Options) u32 {
    if (builtin.single_threaded) return 1;
    if (count < options.inline_threshold or count <= 1) return 1;
    const requested: usize = if (options.workers == 0) std.Thread.getCpuCount() catch 1 else options.workers;
    const useful = @max(1, count / items_per_worker_min);
    const workers: u32 = @intCast(@min(requested, workers_max, useful));
    assert(workers >= 1 and workers <= workers_max);
    return workers;
}

fn chunkSize(count: usize, workers: u32) usize {
    assert(workers >= 1);
    const chunk = std.math.clamp(count / (workers * chunks_per_worker), 1, chunk_size_max);
    // Even, so that no chunk but the last leaves an item without a pair.
    const even = std.mem.alignForward(usize, chunk, 2);
    assert(even >= 2 and even <= chunk_size_max);
    return even;
}

/// Calls `task.process(start, end)` on disjoint ranges covering `0..count` and returns once all
/// are done. Threads take ranges from a shared counter; the calling thread works too, and carries
/// on alone if a thread cannot be spawned. No allocation: one worker stack per spawned thread.
/// A panic in a worker ends the process, as on the calling thread.
pub fn forEachRange(task: anytype, count: usize, options: Options) void {
    const workers = workerCount(count, options);
    if (workers == 1) {
        task.process(0, count);
        return;
    }
    const Queue = RangeQueue(@TypeOf(task));
    assert(count <= std.math.maxInt(usize) / 2);
    var queue: Queue = .{ .task = task, .count = count, .chunk = chunkSize(count, workers) };
    var threads: [workers_max - 1]std.Thread = undefined;
    var spawned: usize = 0;
    while (spawned < workers - 1) : (spawned += 1) {
        const config: std.Thread.SpawnConfig = .{ .stack_size = worker_stack_size };
        threads[spawned] = std.Thread.spawn(config, Queue.drain, .{&queue}) catch break;
    }
    queue.drain();
    for (threads[0..spawned]) |thread| thread.join();
    assert(queue.next.load(.monotonic) >= count);
}

fn RangeQueue(comptime Task: type) type {
    return struct {
        task: Task,
        count: usize,
        chunk: usize,
        next: std.atomic.Value(usize) = .init(0),

        fn drain(self: *@This()) void {
            const chunks_max = self.count / self.chunk + 1;
            for (0..chunks_max) |_| {
                const start = self.next.fetchAdd(self.chunk, .monotonic);
                if (start >= self.count) return;
                self.task.process(start, @min(start + self.chunk, self.count));
            }
        }
    };
}

const keygen = @import("keygen.zig");
const sign = @import("sign.zig");

const test_keys_per_degree = 2;
const test_signatures_per_key = 4;
const test_degrees = [_]u32{ params.logn_512, params.logn_1024 };
const test_contexts = [_][]const u8{ "", "domain", "block", "x" ** params.context_size_max };
const test_messages = [_][]const u8{ "message", "transfer", "", "vote" };
const test_batch_max = 2000;
const test_workers = [_]u32{ 1, 2, 3, 7, 12, 64 };

const Signed = struct {
    logn: u32,
    key: [params.verifyingKeySize(params.logn_max)]u8,
    decoded: VerifyingKey,
    signature: [params.signatureSize(params.logn_max)]u8,
    altered: [params.signatureSize(params.logn_max)]u8,
    context: []const u8,
    message: []const u8,

    fn keyBytes(self: *const Signed) []const u8 {
        return self.key[0..params.verifyingKeySize(self.logn)];
    }

    fn signatureBytes(self: *const Signed) []const u8 {
        return self.signature[0..params.signatureSize(self.logn)];
    }

    fn alteredBytes(self: *const Signed) []const u8 {
        return self.altered[0..params.signatureSize(self.logn)];
    }
};

const test_signed_count = test_degrees.len * test_keys_per_degree * test_signatures_per_key;

var test_scratch: keygen.Scratch = undefined;
var test_signing_key: sign.SigningKey = undefined;
var test_signed: [test_signed_count]Signed = undefined;
var test_items: [test_batch_max]Item = undefined;
var test_expected: [test_batch_max]bool = undefined;
var test_results: [test_batch_max]bool = undefined;
var test_statuses: [test_batch_max]Status = undefined;
var test_ready = false;
const test_bad_key_header = [_]u8{0x29} ++ [_]u8{0} ** (params.verifyingKeySize(params.logn_512) - 1);
const test_short_mu = [_]u8{0} ** (params.mu_size - 1);

fn testSetup() !void {
    if (test_ready) return;
    var index: usize = 0;
    for (test_degrees) |logn| {
        for (0..test_keys_per_degree) |key_index| {
            var seed = [_]u8{0} ** params.seed_size;
            seed[0] = @intCast(logn);
            seed[1] = @intCast(key_index);
            var signing_key_bytes: [params.signingKeySize(params.logn_max)]u8 = undefined;
            var key_bytes: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
            const sk = signing_key_bytes[0..params.signingKeySize(logn)];
            const vk = key_bytes[0..params.verifyingKeySize(logn)];
            keygen.generate(logn, &seed, sk, vk, &test_scratch);
            try test_signing_key.init(sk);
            for (0..test_signatures_per_key) |signature_index| {
                try testSign(&test_signed[index], logn, vk, signature_index);
                index += 1;
            }
        }
    }
    assert(index == test_signed_count);
    test_ready = true;
}

fn testSign(signed: *Signed, logn: u32, key: []const u8, signature_index: usize) !void {
    signed.logn = logn;
    signed.context = test_contexts[signature_index];
    signed.message = test_messages[signature_index];
    @memcpy(signed.key[0..key.len], key);
    signed.decoded = try VerifyingKey.decode(key);
    var randomness = [_]u8{0} ** sign.randomness_size;
    randomness[0] = @intCast(signature_index);
    const signature = signed.signature[0..params.signatureSize(logn)];
    try test_signing_key.sign(&randomness, signed.context, .raw, signed.message, signature);
    @memcpy(signed.altered[0..signature.len], signature);
    signed.altered[signature.len / 2] ^= 0x10;
}

const TestKind = enum {
    valid_encoded,
    valid_decoded,
    altered,
    wrong_key,
    wrong_degree,
    wrong_context,
    wrong_message,
    truncated_signature,
    truncated_key,
    bad_key_header,
    context_too_long,
    short_external_mu,
};

fn testItem(random: std.Random) Item {
    const signed = &test_signed[random.uintLessThan(usize, test_signed_count)];
    const other = &test_signed[random.uintLessThan(usize, test_signed_count)];
    var item: Item = .{
        .verifying_key = .{ .encoded = signed.keyBytes() },
        .signature = signed.signatureBytes(),
        .context = signed.context,
        .id = .raw,
        .message = signed.message,
    };
    switch (random.enumValue(TestKind)) {
        .valid_encoded => {},
        .valid_decoded => item.verifying_key = .{ .decoded = &signed.decoded },
        .altered => item.signature = signed.alteredBytes(),
        .wrong_key => item.verifying_key = .{ .decoded = &other.decoded },
        .wrong_degree => item.verifying_key = .{ .encoded = other.keyBytes() },
        .wrong_context => item.context = "other",
        .wrong_message => item.message = other.message,
        .truncated_signature => item.signature = item.signature[0 .. item.signature.len - 1],
        .truncated_key => item.verifying_key = .{ .encoded = signed.keyBytes()[1..] },
        .bad_key_header => item.verifying_key = .{ .encoded = &test_bad_key_header },
        .context_too_long => item.context = "y" ** (params.context_size_max + 1),
        .short_external_mu => {
            item.id = .external_mu;
            item.message = &test_short_mu;
        },
    }
    return item;
}

fn testSequential(item: *const Item) bool {
    const decoded = switch (item.verifying_key) {
        .decoded => |key| key.*,
        .encoded => |bytes| VerifyingKey.decode(bytes) catch return false,
    };
    return decoded.verify(item.signature, item.context, item.id, item.message) catch false;
}

fn testBatch(random: std.Random, count: usize) ![]const Item {
    assert(count <= test_batch_max);
    for (test_items[0..count], test_expected[0..count]) |*item, *expected| {
        item.* = testItem(random);
        expected.* = testSequential(item);
    }
    return test_items[0..count];
}

test "batch results equal sequential verification for every worker count" {
    try testSetup();
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const random = prng.random();
    const counts = [_]usize{ 0, 1, 2, 9, test_batch_max, random.uintAtMost(usize, test_batch_max), random.uintAtMost(usize, test_batch_max) };
    for (counts) |count| {
        const items = try testBatch(random, count);
        if (count >= 100) {
            try std.testing.expect(std.mem.indexOfScalar(bool, test_expected[0..count], true) != null);
            try std.testing.expect(std.mem.indexOfScalar(bool, test_expected[0..count], false) != null);
        }
        for (test_workers) |workers| {
            @memset(test_results[0..count], false);
            verifyBatch(items, test_results[0..count], .{ .workers = workers, .inline_threshold = 0 });
            try std.testing.expectEqualSlices(bool, test_expected[0..count], test_results[0..count]);
        }
    }
}

test "batch status, default options and caller ranges agree with sequential verification" {
    try testSetup();
    var prng = std.Random.DefaultPrng.init(0xba7c);
    const random = prng.random();
    const count = random.uintAtMost(usize, test_batch_max);
    const items = try testBatch(random, count);
    verifyBatchStatus(items, test_statuses[0..count], .{});
    for (items, test_statuses[0..count], test_expected[0..count]) |*item, status, expected| {
        try std.testing.expectEqual(expected, status == .valid);
        try std.testing.expectEqual(verifyItem(item), status);
    }
    @memset(test_results[0..count], false);
    const middle = count / 3;
    verifyRange(items, test_results[0..count], middle, count);
    verifyRange(items, test_results[0..count], 0, middle);
    try std.testing.expectEqualSlices(bool, test_expected[0..count], test_results[0..count]);
}

test "batch results are deterministic across runs" {
    try testSetup();
    var prng = std.Random.DefaultPrng.init(0xd37e);
    const count = 777;
    const items = try testBatch(prng.random(), count);
    var first: [count]bool = undefined;
    verifyBatch(items, &first, .{ .workers = 12, .inline_threshold = 0 });
    for (0..3) |_| {
        verifyBatch(items, test_results[0..count], .{ .workers = 12, .inline_threshold = 0 });
        try std.testing.expectEqualSlices(bool, &first, test_results[0..count]);
    }
    try std.testing.expectEqualSlices(bool, test_expected[0..count], &first);
}

test "statuses name the reason an item is rejected" {
    try testSetup();
    const signed = &test_signed[0];
    var item: Item = .{
        .verifying_key = .{ .decoded = &signed.decoded },
        .signature = signed.signatureBytes(),
        .context = signed.context,
        .id = .raw,
        .message = signed.message,
    };
    try std.testing.expectEqual(Status.valid, verifyItem(&item));
    item.signature = signed.alteredBytes();
    try std.testing.expectEqual(Status.invalid_signature, verifyItem(&item));
    item.context = "z" ** (params.context_size_max + 1);
    try std.testing.expectEqual(Status.context_too_long, verifyItem(&item));
    item.context = "";
    item.id = .external_mu;
    item.message = &test_short_mu;
    try std.testing.expectEqual(Status.invalid_external_mu, verifyItem(&item));
    item.verifying_key = .{ .encoded = &test_bad_key_header };
    try std.testing.expectEqual(Status.invalid_key, verifyItem(&item));
}

test "a pair of items gets the status of each alone" {
    try testSetup();
    var prng = std.Random.DefaultPrng.init(0x2b1d);
    const items = try testBatch(prng.random(), test_batch_max);
    var seen = std.EnumSet(Status).initEmpty();
    var index: usize = 0;
    while (index < items.len) : (index += 2) {
        const statuses = verifyPair(items[index..][0..2]);
        for (statuses, items[index..][0..2]) |status, *item| {
            try std.testing.expectEqual(verifyItem(item), status);
            seen.insert(status);
        }
    }
    try std.testing.expect(seen.eql(std.EnumSet(Status).initFull()));
}

test "worker count follows the options" {
    try std.testing.expectEqual(@as(u32, 1), workerCount(0, .{ .inline_threshold = 0 }));
    try std.testing.expectEqual(@as(u32, 1), workerCount(1, .{ .workers = 8, .inline_threshold = 0 }));
    try std.testing.expectEqual(@as(u32, 1), workerCount(100, .{ .workers = 8, .inline_threshold = 101 }));
    if (builtin.single_threaded) return;
    try std.testing.expectEqual(@as(u32, 1), workerCount(7, .{ .workers = 8, .inline_threshold = 0 }));
    try std.testing.expectEqual(@as(u32, 3), workerCount(12, .{ .workers = 8, .inline_threshold = 0 }));
    try std.testing.expectEqual(@as(u32, 8), workerCount(100, .{ .workers = 8, .inline_threshold = 0 }));
    try std.testing.expectEqual(workers_max, workerCount(10_000, .{ .workers = 1000, .inline_threshold = 0 }));
    try std.testing.expect(workerCount(10_000, .{}) >= 1);
}
