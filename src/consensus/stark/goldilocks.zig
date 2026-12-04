const std = @import("std");

/// Goldilocks prime: p = 2^64 - 2^32 + 1
pub const MODULUS: u64 = 0xFFFF_FFFF_0000_0001;
pub const EPSILON: u64 = 0xFFFF_FFFF; // 2^32 - 1

pub const Fp = packed struct {
    val: u64,

    pub const ZERO: Fp = .{ .val = 0 };
    pub const ONE: Fp = .{ .val = 1 };

    pub inline fn fromCanonical(v: u64) Fp {
        return .{ .val = if (v >= MODULUS) v - MODULUS else v };
    }

    pub inline fn add(a: Fp, b: Fp) Fp {
        const sum, const carry = @addWithOverflow(a.val, b.val);
        const adjusted, const carry2 = @addWithOverflow(sum, if (carry == 1) EPSILON else 0);
        const res = adjusted + (if (carry2 == 1) EPSILON else 0);
        return fromCanonical(res);
    }

    pub inline fn sub(a: Fp, b: Fp) Fp {
        const diff, const borrow = @subWithOverflow(a.val, b.val);
        return .{ .val = if (borrow == 1) diff -% EPSILON else diff };
    }

    pub inline fn mul(a: Fp, b: Fp) Fp {
        const prod: u128 = @as(u128, a.val) * @as(u128, b.val);
        return reduce128(prod);
    }

    pub inline fn square(a: Fp) Fp {
        return a.mul(a);
    }

    pub inline fn reduce128(x: u128) Fp {
        const x_lo: u64 = @truncate(x);
        const x_hi: u64 = @truncate(x >> 64);
        const x_hi_hi: u64 = x_hi >> 32;
        const x_hi_lo: u64 = x_hi & EPSILON;

        const t0, const borrow = @subWithOverflow(x_lo, x_hi_hi);
        const t1 = if (borrow == 1) t0 -% EPSILON else t0;

        const t2 = x_hi_lo * EPSILON;
        const sum, const carry = @addWithOverflow(t1, t2);
        const res = sum + (if (carry == 1) EPSILON else 0);
        return fromCanonical(res);
    }

    pub fn pow(self: Fp, exp: u64) Fp {
        var result = Fp.ONE;
        var base = self;
        var e = exp;
        while (e > 0) : (e >>= 1) {
            if ((e & 1) == 1) {
                result = result.mul(base);
            }
            base = base.square();
        }
        return result;
    }

    /// Multiplicative inverse via Fermat's Little Theorem: a^(p - 2) mod p
    pub fn inv(self: Fp) Fp {
        return self.pow(MODULUS - 2);
    }

    pub inline fn eql(a: Fp, b: Fp) bool {
        return a.val == b.val;
    }
};

/// Quadratic extension field F_p^2 = F_p[X] / (X^2 - 7)
pub const Fp2 = struct {
    c0: Fp,
    c1: Fp,

    pub const ZERO: Fp2 = .{ .c0 = Fp.ZERO, .c1 = Fp.ZERO };
    pub const ONE: Fp2 = .{ .c0 = Fp.ONE, .c1 = Fp.ZERO };

    pub inline fn add(a: Fp2, b: Fp2) Fp2 {
        return .{ .c0 = a.c0.add(b.c0), .c1 = a.c1.add(b.c1) };
    }

    pub inline fn sub(a: Fp2, b: Fp2) Fp2 {
        return .{ .c0 = a.c0.sub(b.c0), .c1 = a.c1.sub(b.c1) };
    }

    pub inline fn scale(a: Fp2, s: Fp) Fp2 {
        return .{ .c0 = a.c0.mul(s), .c1 = a.c1.mul(s) };
    }

    /// Karatsuba multiplication over F_p[X] / (X^2 - 7)
    pub inline fn mul(a: Fp2, b: Fp2) Fp2 {
        const a0b0 = a.c0.mul(b.c0);
        const a1b1 = a.c1.mul(b.c1);
        const seven_a1b1 = a1b1.mul(Fp.fromCanonical(7));
        const cross = a.c0.add(a.c1).mul(b.c0.add(b.c1)).sub(a0b0).sub(a1b1);
        return .{
            .c0 = a0b0.add(seven_a1b1),
            .c1 = cross,
        };
    }

    pub inline fn eql(a: Fp2, b: Fp2) bool {
        return a.c0.eql(b.c0) and a.c1.eql(b.c1);
    }
};
