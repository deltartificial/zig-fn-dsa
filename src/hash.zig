const std = @import("std");
const params = @import("params.zig");
const shake256 = @import("shake.zig");

pub const Shake256 = shake256.Shake256;
/// Whether hashToPointPair takes about the time of one hashToPointWith.
pub const hashes_pairs = shake256.permutes_pairs;

pub const HashIdentifier = struct {
    oid: []const u8,

    pub const raw: HashIdentifier = .{ .oid = &.{0x00} };
    pub const external_mu: HashIdentifier = .{ .oid = &.{0xFE} };
    pub const sha256: HashIdentifier = nist(0x01);
    pub const sha384: HashIdentifier = nist(0x02);
    pub const sha512: HashIdentifier = nist(0x03);
    pub const sha512_256: HashIdentifier = nist(0x06);
    pub const sha3_256: HashIdentifier = nist(0x08);
    pub const sha3_384: HashIdentifier = nist(0x09);
    pub const sha3_512: HashIdentifier = nist(0x0A);
    pub const shake128: HashIdentifier = nist(0x0B);
    pub const shake256: HashIdentifier = nist(0x0C);

    fn nist(comptime last: u8) HashIdentifier {
        return .{ .oid = &[_]u8{ 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last } };
    }

    pub fn isRaw(self: HashIdentifier) bool {
        return self.oid.len == 1 and self.oid[0] == 0x00;
    }

    pub fn isExternalMu(self: HashIdentifier) bool {
        return self.oid.len == 1 and self.oid[0] == 0xFE;
    }
};

pub fn hashVerifyingKey(verifying_key: []const u8, out: *[params.hashed_key_size]u8) void {
    std.debug.assert(verifying_key.len >= 1);
    var shake = Shake256.init(.{});
    shake.update(verifying_key);
    shake.squeeze(out);
}

pub fn computeMu(
    hashed_key: *const [params.hashed_key_size]u8,
    context: []const u8,
    id: HashIdentifier,
    message: []const u8,
    out: *[params.mu_size]u8,
) void {
    std.debug.assert(context.len <= params.context_size_max);
    std.debug.assert(id.oid.len >= 1);
    std.debug.assert(!id.isExternalMu());
    const raw = id.isRaw();
    var shake = Shake256.init(.{});
    shake.update(hashed_key);
    shake.update(&.{@intFromBool(!raw)});
    shake.update(&.{@intCast(context.len)});
    shake.update(context);
    if (!raw) shake.update(id.oid);
    shake.update(message);
    shake.squeeze(out);
}

const hash_rejection_limit: u16 = 61445;

const Idle = struct {
    inline fn step(self: *Idle) void {
        _ = self;
    }
};

pub fn hashToPoint(nonce: []const u8, mu: *const [params.mu_size]u8, c: []u16) void {
    var idle: Idle = .{};
    hashToPointWith(nonce, mu, c, &idle);
}

/// Steps of the side work of hashToPointWith run after each block squeezed.
const side_steps_per_block = 8;

/// hashToPoint, running `side.step()` after each block squeezed: independent integer work the
/// core overlaps with the next permutation, on NEON with the SHA3 extension.
pub fn hashToPointWith(nonce: []const u8, mu: *const [params.mu_size]u8, c: []u16, side: anytype) void {
    std.debug.assert(nonce.len == params.nonce_size);
    std.debug.assert(c.len >= 4);
    std.debug.assert(c.len <= params.n_max);
    var shake = Shake256.init(.{});
    shake.update(nonce);
    shake.update(mu);
    var buffer: [136]u8 = undefined;
    var filled: usize = 0;
    while (filled < c.len) {
        shake.squeeze(&buffer);
        for (0..side_steps_per_block) |_| side.step();
        filled = sampleBlock(&buffer, c, filled);
    }
    std.debug.assert(filled == c.len);
}

/// Reduces the words of a block under the rejection limit into `c` from `start` on, until it is
/// full; returns the number of its coefficients filled.
inline fn sampleBlock(block: *const [136]u8, c: []u16, start: usize) usize {
    var filled = start;
    var position: usize = 0;
    while (position < block.len and filled < c.len) : (position += 2) {
        const w = std.mem.readInt(u16, block[position..][0..2], .little);
        c[filled] = @intCast(w % params.q);
        filled += @intFromBool(w < hash_rejection_limit);
    }
    return filled;
}

/// hashToPointWith of two messages, whose blocks come out of the same permutations. The points may
/// have different degrees: the blocks left are nothing to the one already full.
pub fn hashToPointPair(
    nonces: [2][]const u8,
    mus: [2]*const [params.mu_size]u8,
    points: [2][]u16,
    sides: anytype,
) void {
    var messages: [2][params.nonce_size + params.mu_size]u8 = undefined;
    for (&messages, nonces, mus, points) |*message, nonce, mu, c| {
        std.debug.assert(nonce.len == params.nonce_size);
        std.debug.assert(c.len >= 4);
        std.debug.assert(c.len <= params.n_max);
        @memcpy(message[0..params.nonce_size], nonce);
        @memcpy(message[params.nonce_size..], mu);
    }
    var shake = shake256.Shake256Pair.init(.{ &messages[0], &messages[1] });
    var blocks: [2][136]u8 = undefined;
    var filled: [2]usize = .{ 0, 0 };
    while (filled[0] < points[0].len or filled[1] < points[1].len) {
        shake.squeeze(&blocks);
        for (0..side_steps_per_block) |_| {
            sides[0].step();
            sides[1].step();
        }
        for (&filled, &blocks, points) |*count, *block, c| count.* = sampleBlock(block, c, count.*);
    }
    std.debug.assert(filled[0] == points[0].len);
    std.debug.assert(filled[1] == points[1].len);
}

test "a pair of messages hashes to the points of each, for every pair of degrees" {
    var prng = std.Random.DefaultPrng.init(0x9a1f);
    const random = prng.random();
    for (params.logn_min..params.logn_max + 1) |first| {
        for (params.logn_min..params.logn_max + 1) |second| {
            const degrees = [2]usize{ params.degree(@intCast(first)), params.degree(@intCast(second)) };
            var nonces: [2][params.nonce_size]u8 = undefined;
            var mus: [2][params.mu_size]u8 = undefined;
            var expected: [2][params.n_max]u16 = undefined;
            var actual: [2][params.n_max]u16 = undefined;
            for (0..2) |half| {
                random.bytes(&nonces[half]);
                random.bytes(&mus[half]);
                hashToPoint(&nonces[half], &mus[half], expected[half][0..degrees[half]]);
            }
            var idle: [2]Idle = .{ .{}, .{} };
            hashToPointPair(
                .{ &nonces[0], &nonces[1] },
                .{ &mus[0], &mus[1] },
                .{ actual[0][0..degrees[0]], actual[1][0..degrees[1]] },
                &idle,
            );
            for (0..2) |half| {
                try std.testing.expectEqualSlices(u16, expected[half][0..degrees[half]], actual[half][0..degrees[half]]);
            }
        }
    }
}
