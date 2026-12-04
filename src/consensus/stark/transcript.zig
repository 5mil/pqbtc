const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;
const gl = @import("goldilocks.zig");

pub const Transcript = struct {
    sponge: Shake256,

    pub fn init(domain_label: []const u8) Transcript {
        var t = Transcript{ .sponge = Shake256.init(.{}) };
        t.sponge.update(domain_label);
        return t;
    }

    pub fn absorbBytes(self: *Transcript, bytes: []const u8) void {
        self.sponge.update(bytes);
    }

    pub fn absorbU64(self: *Transcript, value: u64) void {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, value, .little);
        self.sponge.update(&buf);
    }

    pub fn absorbFp2(self: *Transcript, elem: gl.Fp2) void {
        self.absorbU64(elem.c0.val);
        self.absorbU64(elem.c1.val);
    }

    pub fn squeezeU64(self: *Transcript) u64 {
        var buf: [8]u8 = undefined;
        self.sponge.squeeze(&buf);
        return std.mem.readInt(u64, &buf, .little);
    }

    pub fn squeezeFp(self: *Transcript) gl.Fp {
        while (true) {
            const candidate = self.squeezeU64();
            if (candidate < gl.MODULUS) {
                return .{ .val = candidate };
            }
        }
    }

    pub fn squeezeFp2(self: *Transcript) gl.Fp2 {
        return .{
            .c0 = self.squeezeFp(),
            .c1 = self.squeezeFp(),
        };
    }
};
