//! Simple HiAE implementation without parallelism.

const std = @import("std");
const assert = std.debug.assert;
const crypto = std.crypto;
const mem = std.mem;
const AesBlock = crypto.core.aes.Block;
const AuthenticationError = std.crypto.errors.AuthenticationError;

const Self = @This();

pub const key_length = 32;
pub const nonce_length = 16;
pub const tag_length = 16;
pub const ad_max_length = 1 << 61;
pub const msg_max_length = 1 << 61;
pub const ct_max_length = msg_max_length + tag_length;

const block_length = AesBlock.block_length;
const rate = block_length * 16;

const State = [16]AesBlock;

s: State,

inline fn aesround(in: AesBlock, rk: AesBlock) AesBlock {
    return in.encrypt(rk);
}

inline fn rotl40(b: AesBlock) AesBlock {
    const v: @Vector(16, u8) = b.toBytes();
    const r: [16]u8 = @shuffle(u8, v, undefined, [16]i32{ 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
    return AesBlock.fromBytes(&r);
}

inline fn rol(self: *Self) void {
    const s = &self.s;
    const t = s[0];
    inline for (0..s.len - 1) |i| s[i] = s[i + 1];
    s[s.len - 1] = t;
}

inline fn update(self: *Self, comptime i: u4, a: AesBlock) void {
    const s = &self.s;
    const t = aesround(s[0 +% i].xorBlocks(s[1 +% i]), a);
    s[0 +% i] = aesround(s[13 +% i], t);
    s[3 +% i] = s[3 +% i].xorBlocks(a);
    s[13 +% i] = s[13 +% i].xorBlocks(a);
}

inline fn updateEnc(self: *Self, comptime i: u4, m: AesBlock) AesBlock {
    const s = &self.s;
    const t = aesround(s[0 +% i].xorBlocks(s[1 +% i]), m);
    const c = t.xorBlocks(rotl40(s[9 +% i]));
    s[0 +% i] = aesround(s[13 +% i], t);
    s[3 +% i] = s[3 +% i].xorBlocks(m);
    s[13 +% i] = s[13 +% i].xorBlocks(m);
    return c;
}

inline fn updateDec(self: *Self, comptime i: u4, c: AesBlock) AesBlock {
    const s = &self.s;
    const t = c.xorBlocks(rotl40(s[9 +% i]));
    const m = aesround(s[0 +% i].xorBlocks(s[1 +% i]), t);
    s[0 +% i] = aesround(s[13 +% i], t);
    s[3 +% i] = s[3 +% i].xorBlocks(m);
    s[13 +% i] = s[13 +% i].xorBlocks(m);
    return m;
}

inline fn diffusionRounds(self: *Self, x0: AesBlock, x1: AesBlock) void {
    @setEvalBranchQuota(10000);
    const s = &self.s;
    inline for (0..2) |_| {
        inline for (0..s.len) |i| {
            const val = if (i % 2 == 0) x0 else x1;
            self.update(@intCast(i), val);
        }
    }
}

fn absorbBatch(self: *Self, ai: *const [rate]u8) void {
    @setEvalBranchQuota(10000);
    const s = &self.s;
    inline for (0..s.len) |i| {
        const m = AesBlock.fromBytes(ai[i * block_length ..][0..block_length]);
        self.update(@intCast(i), m);
    }
}

fn absorb(self: *Self, ai: *const [block_length]u8) void {
    const m = AesBlock.fromBytes(ai);
    self.update(0, m);
    self.rol();
}

fn encBatch(self: *Self, ci: *[rate]u8, mi: *const [rate]u8) void {
    @setEvalBranchQuota(10000);
    const s = &self.s;
    inline for (0..s.len) |i| {
        const m = AesBlock.fromBytes(mi[i * block_length ..][0..block_length]);
        ci[i * block_length ..][0..block_length].* = self.updateEnc(@intCast(i), m).toBytes();
    }
}

fn enc(self: *Self, ci: *[block_length]u8, mi: *const [block_length]u8) void {
    const m = AesBlock.fromBytes(mi);
    ci.* = self.updateEnc(0, m).toBytes();
    self.rol();
}

fn decBatch(self: *Self, mi: *[rate]u8, ci: *const [rate]u8) void {
    @setEvalBranchQuota(10000);
    const s = &self.s;
    inline for (0..s.len) |i| {
        const c = AesBlock.fromBytes(ci[i * block_length ..][0..block_length]);
        const m = self.updateDec(@intCast(i), c);
        mi[i * block_length ..][0..block_length].* = m.toBytes();
    }
}

fn dec(self: *Self, mi: *[block_length]u8, ci: *const [block_length]u8) void {
    const c = AesBlock.fromBytes(ci);
    const m = self.updateDec(0, c);
    self.rol();
    mi.* = m.toBytes();
}

fn decPartial(self: *Self, mi: []u8, ci: []const u8) void {
    const s = &self.s;
    var c_padded: [block_length]u8 = @splat(0);
    @memcpy(c_padded[0..ci.len], ci);
    const ks = aesround(s[0].xorBlocks(s[1]), AesBlock.fromBytes(&c_padded)).xorBlocks(rotl40(s[9]));
    const ks_bytes = ks.toBytes();
    @memcpy(c_padded[ci.len..], ks_bytes[ci.len..]);
    const c = AesBlock.fromBytes(&c_padded);
    const m = self.updateDec(0, c);
    self.rol();
    const m_bytes = m.toBytes();
    @memcpy(mi, m_bytes[0..mi.len]);
}

fn init(key: [key_length]u8, nonce: [nonce_length]u8) Self {
    const c0_v = AesBlock.fromBytes(&[16]u8{ 0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34 });
    const c1_v = AesBlock.fromBytes(&[16]u8{ 0x4a, 0x40, 0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d, 0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8 });
    const k0_v = AesBlock.fromBytes(&key[0..16].*);
    const k1_v = AesBlock.fromBytes(&key[16..].*);
    const nonce_v = AesBlock.fromBytes(&nonce);
    const zero_v = AesBlock.fromBytes(&@as([16]u8, @splat(0x00)));
    var self = Self{ .s = State{
        c0_v,   k0_v,   c0_v,                    nonce_v,
        zero_v, k0_v,   zero_v,                  c1_v,
        k1_v,   zero_v, nonce_v.xorBlocks(k1_v), c0_v,
        c1_v,   k1_v,   zero_v,                  c0_v.xorBlocks(c1_v),
    } };
    self.diffusionRounds(k0_v, k1_v);

    return self;
}

fn finalize(self: *Self, ad_len: usize, msg_len: usize) [tag_length]u8 {
    var s = &self.s;
    var b: [block_length]u8 = undefined;
    mem.writeInt(u64, b[0..8], @as(u64, ad_len) * 8, .little);
    mem.writeInt(u64, b[8..16], @as(u64, msg_len) * 8, .little);
    const t = AesBlock.fromBytes(&b);
    self.diffusionRounds(t, t);
    var tag = s[0];
    for (s[1..]) |x| tag = tag.xorBlocks(x);
    return tag.toBytes();
}

fn finalizeMac(self: *Self, data_len: usize) [tag_length]u8 {
    return self.finalize(data_len, 0);
}

pub fn encrypt(
    ct: []u8,
    msg: []const u8,
    ad: []const u8,
    key: [key_length]u8,
    nonce: [nonce_length]u8,
) [tag_length]u8 {
    assert(msg.len <= msg_max_length);
    assert(ad.len <= ad_max_length);
    assert(ct.len == msg.len);

    var hiae = init(key, nonce);

    var i: usize = 0;
    while (i + rate <= ad.len) : (i += rate) {
        hiae.absorbBatch(ad[i..][0..rate]);
    }
    while (i + block_length <= ad.len) : (i += block_length) {
        hiae.absorb(ad[i..][0..block_length]);
    }
    const left = ad.len % block_length;
    if (left > 0) {
        var pad: [block_length]u8 = @splat(0);
        @memcpy(pad[0..left], ad[i..]);
        hiae.absorb(&pad);
    }

    i = 0;
    while (i + rate <= msg.len) : (i += rate) {
        hiae.encBatch(ct[i..][0..rate], msg[i..][0..rate]);
    }
    while (i + block_length <= msg.len) : (i += block_length) {
        hiae.enc(ct[i..][0..block_length], msg[i..][0..block_length]);
    }
    if (msg.len % block_length > 0) {
        var pad: [block_length]u8 = @splat(0);
        @memcpy(pad[0..msg[i..].len], msg[i..]);
        hiae.enc(&pad, &pad);
        @memcpy(ct[i..], pad[0..ct[i..].len]);
    }

    return hiae.finalize(ad.len, msg.len);
}

pub fn decrypt(
    msg: []u8,
    ct: []const u8,
    tag: [tag_length]u8,
    ad: []const u8,
    key: [key_length]u8,
    nonce: [nonce_length]u8,
) AuthenticationError!void {
    assert(ct.len <= ct_max_length);
    assert(ad.len <= ad_max_length);
    assert(ct.len == msg.len);
    var hiae = init(key, nonce);

    var i: usize = 0;
    while (i + rate <= ad.len) : (i += rate) {
        hiae.absorbBatch(ad[i..][0..rate]);
    }
    while (i + block_length <= ad.len) : (i += block_length) {
        hiae.absorb(ad[i..][0..block_length]);
    }
    const left = ad.len % block_length;
    if (left > 0) {
        var pad: [block_length]u8 = @splat(0);
        @memcpy(pad[0..left], ad[i..]);
        hiae.absorb(&pad);
    }

    i = 0;
    while (i + rate <= ct.len) : (i += rate) {
        hiae.decBatch(msg[i..][0..rate], ct[i..][0..rate]);
    }
    while (i + block_length <= ct.len) : (i += block_length) {
        hiae.dec(msg[i..][0..block_length], ct[i..][0..block_length]);
    }
    if (ct.len % block_length > 0) {
        hiae.decPartial(msg[i..], ct[i..]);
    }

    const expected_tag = hiae.finalize(ad.len, msg.len);
    if (!crypto.timing_safe.eql([expected_tag.len]u8, expected_tag, tag)) {
        crypto.secureZero(u8, msg);
        return error.AuthenticationFailed;
    }
}

pub fn mac(
    data: []const u8,
    key: [key_length]u8,
    nonce: [nonce_length]u8,
) [tag_length]u8 {
    assert(data.len <= ad_max_length);
    var hiae = init(key, nonce);

    var i: usize = 0;
    while (i + rate <= data.len) : (i += rate) {
        hiae.absorbBatch(data[i..][0..rate]);
    }
    while (i + block_length <= data.len) : (i += block_length) {
        hiae.absorb(data[i..][0..block_length]);
    }
    const left = data.len % block_length;
    if (left > 0) {
        var pad: [block_length]u8 = @splat(0);
        @memcpy(pad[0..left], data[i..]);
        hiae.absorb(&pad);
    }
    return hiae.finalizeMac(data.len);
}
