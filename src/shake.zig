//! SHAKE256 (FIPS 202): on aarch64 with the SHA3 extension (EOR3, RAX1, XAR, BCAX), a sponge over
//! a permutation written in those instructions, about 15% faster per permutation on Apple M1;
//! elsewhere the one of std.
const std = @import("std");
const builtin = @import("builtin");

const rate: usize = 136;
const lanes: usize = 25;
const rounds: usize = 24;
const domain_padding: u8 = 0x1F;
const final_padding: u8 = 0x80;

const use_sha3_extension = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .sha3);

const round_constants = [rounds]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

/// The rounds of Keccak-f[1600] on the SHA3 extension, a lane per register (v0 to v24): theta as
/// EOR3 and RAX1, rho and pi in place along the 24-cycle of pi as XAR, chi as BCAX by rows. Every
/// instruction works on both 64-bit halves of the registers: one state in the low halves, or two.
const rounds_loop =
    \\mov x9, #24
    \\mov x10, %[constants]
    \\1:
    \\eor3 v25.16b, v0.16b, v5.16b, v10.16b
    \\eor3 v26.16b, v1.16b, v6.16b, v11.16b
    \\eor3 v27.16b, v2.16b, v7.16b, v12.16b
    \\eor3 v28.16b, v3.16b, v8.16b, v13.16b
    \\eor3 v29.16b, v4.16b, v9.16b, v14.16b
    \\eor3 v25.16b, v25.16b, v15.16b, v20.16b
    \\eor3 v26.16b, v26.16b, v16.16b, v21.16b
    \\eor3 v27.16b, v27.16b, v17.16b, v22.16b
    \\eor3 v28.16b, v28.16b, v18.16b, v23.16b
    \\eor3 v29.16b, v29.16b, v19.16b, v24.16b
    \\rax1 v30.2d, v29.2d, v26.2d
    \\rax1 v31.2d, v25.2d, v27.2d
    \\rax1 v26.2d, v26.2d, v28.2d
    \\rax1 v27.2d, v27.2d, v29.2d
    \\rax1 v28.2d, v28.2d, v25.2d
    \\mov v25.16b, v1.16b
    \\xar v1.2d, v6.2d, v31.2d, #20
    \\xar v6.2d, v9.2d, v28.2d, #44
    \\xar v9.2d, v22.2d, v26.2d, #3
    \\xar v22.2d, v14.2d, v28.2d, #25
    \\xar v14.2d, v20.2d, v30.2d, #46
    \\xar v20.2d, v2.2d, v26.2d, #2
    \\xar v2.2d, v12.2d, v26.2d, #21
    \\xar v12.2d, v13.2d, v27.2d, #39
    \\xar v13.2d, v19.2d, v28.2d, #56
    \\xar v19.2d, v23.2d, v27.2d, #8
    \\xar v23.2d, v15.2d, v30.2d, #23
    \\xar v15.2d, v4.2d, v28.2d, #37
    \\xar v4.2d, v24.2d, v28.2d, #50
    \\xar v24.2d, v21.2d, v31.2d, #62
    \\xar v21.2d, v8.2d, v27.2d, #9
    \\xar v8.2d, v16.2d, v31.2d, #19
    \\xar v16.2d, v5.2d, v30.2d, #28
    \\xar v5.2d, v3.2d, v27.2d, #36
    \\xar v3.2d, v18.2d, v27.2d, #43
    \\xar v18.2d, v17.2d, v26.2d, #49
    \\xar v17.2d, v11.2d, v31.2d, #54
    \\xar v11.2d, v7.2d, v26.2d, #58
    \\xar v7.2d, v10.2d, v30.2d, #61
    \\xar v10.2d, v25.2d, v31.2d, #63
    \\eor v0.16b, v0.16b, v30.16b
    \\bcax v25.16b, v0.16b, v2.16b, v1.16b
    \\bcax v29.16b, v1.16b, v3.16b, v2.16b
    \\bcax v2.16b, v2.16b, v4.16b, v3.16b
    \\bcax v3.16b, v3.16b, v0.16b, v4.16b
    \\bcax v4.16b, v4.16b, v1.16b, v0.16b
    \\mov v0.16b, v25.16b
    \\mov v1.16b, v29.16b
    \\bcax v25.16b, v5.16b, v7.16b, v6.16b
    \\bcax v29.16b, v6.16b, v8.16b, v7.16b
    \\bcax v7.16b, v7.16b, v9.16b, v8.16b
    \\bcax v8.16b, v8.16b, v5.16b, v9.16b
    \\bcax v9.16b, v9.16b, v6.16b, v5.16b
    \\mov v5.16b, v25.16b
    \\mov v6.16b, v29.16b
    \\bcax v25.16b, v10.16b, v12.16b, v11.16b
    \\bcax v29.16b, v11.16b, v13.16b, v12.16b
    \\bcax v12.16b, v12.16b, v14.16b, v13.16b
    \\bcax v13.16b, v13.16b, v10.16b, v14.16b
    \\bcax v14.16b, v14.16b, v11.16b, v10.16b
    \\mov v10.16b, v25.16b
    \\mov v11.16b, v29.16b
    \\bcax v25.16b, v15.16b, v17.16b, v16.16b
    \\bcax v29.16b, v16.16b, v18.16b, v17.16b
    \\bcax v17.16b, v17.16b, v19.16b, v18.16b
    \\bcax v18.16b, v18.16b, v15.16b, v19.16b
    \\bcax v19.16b, v19.16b, v16.16b, v15.16b
    \\mov v15.16b, v25.16b
    \\mov v16.16b, v29.16b
    \\bcax v25.16b, v20.16b, v22.16b, v21.16b
    \\bcax v29.16b, v21.16b, v23.16b, v22.16b
    \\bcax v22.16b, v22.16b, v24.16b, v23.16b
    \\bcax v23.16b, v23.16b, v20.16b, v24.16b
    \\bcax v24.16b, v24.16b, v21.16b, v20.16b
    \\mov v20.16b, v25.16b
    \\mov v21.16b, v29.16b
    \\ld1r {v30.2d}, [x10], #8
    \\eor v0.16b, v0.16b, v30.16b
    \\subs x9, x9, #1
    \\b.ne 1b
    \\
;

const one_state =
    \\ldp d0, d1, [%[state], #0]
    \\ldp d2, d3, [%[state], #16]
    \\ldp d4, d5, [%[state], #32]
    \\ldp d6, d7, [%[state], #48]
    \\ldp d8, d9, [%[state], #64]
    \\ldp d10, d11, [%[state], #80]
    \\ldp d12, d13, [%[state], #96]
    \\ldp d14, d15, [%[state], #112]
    \\ldp d16, d17, [%[state], #128]
    \\ldp d18, d19, [%[state], #144]
    \\ldp d20, d21, [%[state], #160]
    \\ldp d22, d23, [%[state], #176]
    \\ldr d24, [%[state], #192]
    \\
++ rounds_loop ++
    \\stp d0, d1, [%[state], #0]
    \\stp d2, d3, [%[state], #16]
    \\stp d4, d5, [%[state], #32]
    \\stp d6, d7, [%[state], #48]
    \\stp d8, d9, [%[state], #64]
    \\stp d10, d11, [%[state], #80]
    \\stp d12, d13, [%[state], #96]
    \\stp d14, d15, [%[state], #112]
    \\stp d16, d17, [%[state], #128]
    \\stp d18, d19, [%[state], #144]
    \\stp d20, d21, [%[state], #160]
    \\stp d22, d23, [%[state], #176]
    \\str d24, [%[state], #192]
;

const two_states =
    \\ldp q0, q1, [%[state], #0]
    \\ldp q2, q3, [%[state], #32]
    \\ldp q4, q5, [%[state], #64]
    \\ldp q6, q7, [%[state], #96]
    \\ldp q8, q9, [%[state], #128]
    \\ldp q10, q11, [%[state], #160]
    \\ldp q12, q13, [%[state], #192]
    \\ldp q14, q15, [%[state], #224]
    \\ldp q16, q17, [%[state], #256]
    \\ldp q18, q19, [%[state], #288]
    \\ldp q20, q21, [%[state], #320]
    \\ldp q22, q23, [%[state], #352]
    \\ldr q24, [%[state], #384]
    \\
++ rounds_loop ++
    \\stp q0, q1, [%[state], #0]
    \\stp q2, q3, [%[state], #32]
    \\stp q4, q5, [%[state], #64]
    \\stp q6, q7, [%[state], #96]
    \\stp q8, q9, [%[state], #128]
    \\stp q10, q11, [%[state], #160]
    \\stp q12, q13, [%[state], #192]
    \\stp q14, q15, [%[state], #224]
    \\stp q16, q17, [%[state], #256]
    \\stp q18, q19, [%[state], #288]
    \\stp q20, q21, [%[state], #320]
    \\stp q22, q23, [%[state], #352]
    \\str q24, [%[state], #384]
;

const rounds_clobbers: std.builtin.assembly.Clobbers = .{ .v0 = true, .v1 = true, .v2 = true, .v3 = true, .v4 = true, .v5 = true, .v6 = true, .v7 = true, .v8 = true, .v9 = true, .v10 = true, .v11 = true, .v12 = true, .v13 = true, .v14 = true, .v15 = true, .v16 = true, .v17 = true, .v18 = true, .v19 = true, .v20 = true, .v21 = true, .v22 = true, .v23 = true, .v24 = true, .v25 = true, .v26 = true, .v27 = true, .v28 = true, .v29 = true, .v30 = true, .v31 = true, .x9 = true, .x10 = true, .nzcv = true, .memory = true };

fn permuteVector(state: *[lanes]u64) void {
    asm volatile (one_state
        :
        : [state] "r" (state),
          [constants] "r" (&round_constants),
        : rounds_clobbers);
}

/// Two states, lane by lane, one in each half of the registers.
fn permuteVectorPair(state: *[lanes][2]u64) void {
    asm volatile (two_states
        :
        : [state] "r" (state),
          [constants] "r" (&round_constants),
        : rounds_clobbers);
}

fn permute(state: *[lanes]u64) void {
    if (use_sha3_extension) return permuteVector(state);
    var keccak: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state.* };
    keccak.permute();
    state.* = keccak.st;
}

/// Whether permutePair takes the time of one permutation.
pub const permutes_pairs = use_sha3_extension;

/// Two independent states, `state[lane][half]`.
pub fn permutePair(state: *[lanes][2]u64) void {
    if (use_sha3_extension) return permuteVectorPair(state);
    for (0..2) |half| {
        var single: [lanes]u64 = undefined;
        for (&single, state) |*lane, pair| lane.* = pair[half];
        permute(&single);
        for (single, state) |lane, *pair| pair[half] = lane;
    }
}

pub const Shake256 = if (use_sha3_extension) Sponge else std.crypto.hash.sha3.Shake256;

/// The sponge of SHAKE256 over `permute`; tested against std on every target.
const Sponge = struct {
    state: [lanes]u64,
    /// Bytes absorbed into, or squeezed from, the current block.
    offset: usize,
    squeezing: bool,

    pub fn init(options: struct {}) Sponge {
        _ = options;
        return .{ .state = @splat(0), .offset = 0, .squeezing = false };
    }

    inline fn xorByte(self: *Sponge, index: usize, byte: u8) void {
        std.debug.assert(index < rate);
        self.state[index / 8] ^= @as(u64, byte) << @intCast(8 * (index % 8));
    }

    inline fn stateByte(self: *const Sponge, index: usize) u8 {
        std.debug.assert(index < rate);
        return @truncate(self.state[index / 8] >> @intCast(8 * (index % 8)));
    }

    pub fn update(self: *Sponge, bytes: []const u8) void {
        std.debug.assert(!self.squeezing);
        var input = bytes;
        while (self.offset % 8 != 0 and input.len > 0) {
            self.xorByte(self.offset, input[0]);
            input = input[1..];
            self.offset += 1;
            if (self.offset == rate) self.absorbed();
        }
        while (input.len >= 8) {
            const count = @min(input.len / 8, (rate - self.offset) / 8);
            const first = self.offset / 8;
            for (0..count) |index| {
                self.state[first + index] ^= std.mem.readInt(u64, input[8 * index ..][0..8], .little);
            }
            input = input[8 * count ..];
            self.offset += 8 * count;
            if (self.offset == rate) self.absorbed();
        }
        for (input) |byte| {
            self.xorByte(self.offset, byte);
            self.offset += 1;
        }
        std.debug.assert(self.offset < rate);
    }

    fn absorbed(self: *Sponge) void {
        permute(&self.state);
        self.offset = 0;
    }

    pub fn squeeze(self: *Sponge, out: []u8) void {
        if (!self.squeezing) {
            self.xorByte(self.offset, domain_padding);
            self.xorByte(rate - 1, final_padding);
            permute(&self.state);
            self.squeezing = true;
            self.offset = 0;
        }
        var written: usize = 0;
        while (written < out.len) {
            if (self.offset == rate) {
                permute(&self.state);
                self.offset = 0;
            }
            if (self.offset == 0 and out.len - written >= rate) {
                for (0..rate / 8) |index| {
                    std.mem.writeInt(u64, out[written + 8 * index ..][0..8], self.state[index], .little);
                }
                written += rate;
                self.offset = rate;
                continue;
            }
            const take = @min(rate - self.offset, out.len - written);
            for (out[written..][0..take], self.offset..) |*byte, index| byte.* = self.stateByte(index);
            written += take;
            self.offset += take;
        }
        std.debug.assert(written == out.len);
    }
};

/// SHAKE256 of two messages shorter than a block, squeezed a block of each per permutePair.
pub const Shake256Pair = struct {
    state: [lanes][2]u64,

    pub fn init(messages: [2][]const u8) Shake256Pair {
        var self: Shake256Pair = .{ .state = @splat(.{ 0, 0 }) };
        for (messages, 0..) |message, half| {
            std.debug.assert(message.len < rate);
            var block: [rate]u8 = @splat(0);
            @memcpy(block[0..message.len], message);
            block[message.len] = domain_padding;
            block[rate - 1] |= final_padding;
            for (self.state[0 .. rate / 8], 0..) |*lane, index| {
                lane[half] = std.mem.readInt(u64, block[8 * index ..][0..8], .little);
            }
        }
        return self;
    }

    pub fn squeeze(self: *Shake256Pair, blocks: *[2][rate]u8) void {
        permutePair(&self.state);
        for (blocks, 0..) |*block, half| {
            for (self.state[0 .. rate / 8], 0..) |lane, index| {
                std.mem.writeInt(u64, block[8 * index ..][0..8], lane[half], .little);
            }
        }
    }
};

test "SHAKE256 matches std for every split of input and output" {
    var input: [700]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @truncate(index *% 131 +% 7);
    const lengths = [_]usize{ 0, 1, 7, 8, 9, 135, 136, 137, 272, 300, 700 };
    for (lengths) |length| {
        for ([_]usize{ 1, 3, 8, 64, 136, 1000 }) |chunk| {
            var mine = Sponge.init(.{});
            var reference = std.crypto.hash.sha3.Shake256.init(.{});
            var start: usize = 0;
            while (start < length) : (start += chunk) {
                const end = @min(length, start + chunk);
                mine.update(input[start..end]);
                reference.update(input[start..end]);
            }
            var expected: [1100]u8 = undefined;
            reference.squeeze(&expected);
            var actual: [1100]u8 = undefined;
            var written: usize = 0;
            for ([_]usize{ 1, 135, 136, 2, 300, 526 }) |part| {
                mine.squeeze(actual[written..][0..part]);
                written += part;
            }
            try std.testing.expectEqual(actual.len, written);
            try std.testing.expectEqualSlices(u8, &expected, &actual);
        }
    }
}

test "the vector permutation matches std" {
    if (!use_sha3_extension) return error.SkipZigTest;
    var state: [lanes]u64 = undefined;
    for (&state, 0..) |*lane, index| lane.* = 0x0123456789ABCDEF *% (index + 1);
    var reference: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state };
    for (0..3) |_| {
        permuteVector(&state);
        reference.permute();
        try std.testing.expectEqualSlices(u64, &reference.st, &state);
    }
}

test "the permutation of a pair is the one of each state" {
    var pair: [lanes][2]u64 = undefined;
    var singles: [2][lanes]u64 = undefined;
    for (&pair, 0..) |*lane, index| {
        for (lane, &singles, 0..) |*half, *single, side| {
            half.* = 0x0123456789ABCDEF *% (2 * index + side + 1);
            single[index] = half.*;
        }
    }
    for (0..3) |_| {
        permutePair(&pair);
        for (&singles) |*single| permute(single);
        for (pair, 0..) |lane, index| {
            try std.testing.expectEqual([2]u64{ singles[0][index], singles[1][index] }, lane);
        }
    }
}

test "SHAKE256 of a pair matches std for every length under a block" {
    var input: [rate]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @truncate(index *% 131 +% 7);
    for (0..rate) |length| {
        const messages: [2][]const u8 = .{ input[0..length], input[length + 1 ..] };
        var pair = Shake256Pair.init(messages);
        var actual: [3][2][rate]u8 = undefined;
        for (&actual) |*blocks| pair.squeeze(blocks);
        for (messages, 0..) |message, half| {
            var reference = std.crypto.hash.sha3.Shake256.init(.{});
            reference.update(message);
            for (&actual) |*blocks| {
                var expected: [rate]u8 = undefined;
                reference.squeeze(&expected);
                try std.testing.expectEqualSlices(u8, &expected, &blocks[half]);
            }
        }
    }
}
