const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;
const mldsa = @import("../../crypto/mldsa.zig");
const slhdsa = @import("../../crypto/slhdsa.zig");

pub const MAX_STACK_ITEMS: usize = 256;
pub const MAX_ELEMENT_SIZE: usize = 8192;
pub const MAX_SCRIPT_SIZE: usize = 10_000;
pub const MAX_OPS_PER_SCRIPT: usize = 201;
pub const MAX_SIGOP_WEIGHT: u32 = 80;
pub const P2MR_LEAF_VERSION: u8 = 0xc0;

pub const ScriptError = error{
    InvalidP2mrProgram,
    MalformedControlBlock,
    MerkleRootMismatch,
    StackOverflow,
    StackUnderflow,
    ElementTooLarge,
    OpCountExceeded,
    SigOpBudgetExceeded,
    DisabledOpcode,
    InvalidSignatureLength,
    InvalidPublicKeyLength,
    SignatureVerificationFailed,
    CleanStackViolation,
    EvalFalse,
};

pub const Opcode = enum(u8) {
    OP_0 = 0x00,
    OP_PUSHDATA1 = 0x4c,
    OP_PUSHDATA2 = 0x4d,
    OP_1 = 0x51,
    OP_VERIFY = 0x69,
    OP_RETURN = 0x6a,
    OP_DUP = 0x76,
    OP_EQUAL = 0x87,
    OP_EQUALVERIFY = 0x88,
    OP_SHAKE256 = 0xa8,
    OP_CHECKSIG_MLDSA = 0xac,
    OP_CHECKSIG_SLH = 0xad,
    OP_CHECKLOCKTIMEVERIFY = 0xb1,
    OP_CHECKSEQUENCEVERIFY = 0xb2,
    _,
};

pub const StackItem = struct {
    buf: [MAX_ELEMENT_SIZE]u8 = undefined,
    len: u16 = 0,

    pub fn slice(self: *const StackItem) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn isTrue(self: *const StackItem) bool {
        return self.len == 1 and self.buf[0] == 0x01;
    }
};

pub const VmState = struct {
    stack: [MAX_STACK_ITEMS]StackItem = undefined,
    depth: usize = 0,
    op_count: usize = 0,
    sigop_weight_used: u32 = 0,

    pub fn push(self: *VmState, data: []const u8) ScriptError!void {
        if (data.len > MAX_ELEMENT_SIZE) return ScriptError.ElementTooLarge;
        if (self.depth >= MAX_STACK_ITEMS) return ScriptError.StackOverflow;
        @memcpy(self.stack[self.depth].buf[0..data.len], data);
        self.stack[self.depth].len = @intCast(data.len);
        self.depth += 1;
    }

    pub fn pop(self: *VmState) ScriptError!*const StackItem {
        if (self.depth == 0) return ScriptError.StackUnderflow;
        self.depth -= 1;
        return &self.stack[self.depth];
    }
};

pub fn computeP2mrLeafHash(leaf_version: u8, script: []const u8) [32]u8 {
    var hasher = Shake256.init(.{});
    hasher.update("PQBTC_P2MR_LEAF_V1");
    hasher.update(&[_]u8{leaf_version});
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(script.len), .little);
    hasher.update(&len_buf);
    hasher.update(script);
    var out: [32]u8 = undefined;
    hasher.squeeze(&out);
    return out;
}

pub fn hashP2mrBranch(a: [32]u8, b: [32]u8) [32]u8 {
    var hasher = Shake256.init(.{});
    hasher.update("PQBTC_P2MR_NODE_V1");
    if (std.mem.order(u8, &a, &b) == .lt) {
        hasher.update(&a);
        hasher.update(&b);
    } else {
        hasher.update(&b);
        hasher.update(&a);
    }
    var out: [32]u8 = undefined;
    hasher.squeeze(&out);
    return out;
}

pub fn verifyP2mrCommitment(
    expected_root: *const [32]u8,
    leaf_script: []const u8,
    control_block: []const u8,
) ScriptError!void {
    if (leaf_script.len > MAX_SCRIPT_SIZE) return ScriptError.InvalidP2mrProgram;
    if (control_block.len < 1 or ((control_block.len - 1) % 32) != 0) {
        return ScriptError.MalformedControlBlock;
    }
    const depth = (control_block.len - 1) / 32;
    if (depth > 32 or control_block[0] != P2MR_LEAF_VERSION) {
        return ScriptError.MalformedControlBlock;
    }

    var current = computeP2mrLeafHash(control_block[0], leaf_script);
    for (0..depth) |i| {
        const offset = 1 + (i * 32);
        var sibling: [32]u8 = undefined;
        @memcpy(&sibling, control_block[offset .. offset + 32]);
        current = hashP2mrBranch(current, sibling);
    }

    if (!std.crypto.timing_safe.eql([32]u8, current, expected_root.*)) {
        return ScriptError.MerkleRootMismatch;
    }
}

pub fn executeP2mrWitness(
    expected_root: *const [32]u8,
    witness_items: []const []const u8,
    sighash: *const [64]u8,
) ScriptError!void {
    if (witness_items.len < 2) return ScriptError.MalformedControlBlock;
    const leaf_script = witness_items[witness_items.len - 2];
    const control_block = witness_items[witness_items.len - 1];

    try verifyP2mrCommitment(expected_root, leaf_script, control_block);

    var vm = VmState{};
    for (witness_items[0 .. witness_items.len - 2]) |arg| {
        try vm.push(arg);
    }

    var pc: usize = 0;
    while (pc < leaf_script.len) {
        const raw_op = leaf_script[pc];
        pc += 1;

        if (raw_op >= 0x01 and raw_op <= 0x4b) {
            const n: usize = raw_op;
            if (pc + n > leaf_script.len) return ScriptError.InvalidP2mrProgram;
            try vm.push(leaf_script[pc .. pc + n]);
            pc += n;
            continue;
        }

        vm.op_count += 1;
        if (vm.op_count > MAX_OPS_PER_SCRIPT) return ScriptError.OpCountExceeded;

        const op: Opcode = @enumFromInt(raw_op);
        switch (op) {
            .OP_0 => try vm.push(&[_]u8{}),
            .OP_1 => try vm.push(&[_]u8{0x01}),
            .OP_PUSHDATA1 => {
                if (pc + 1 > leaf_script.len) return ScriptError.InvalidP2mrProgram;
                const n: usize = leaf_script[pc];
                pc += 1;
                if (pc + n > leaf_script.len) return ScriptError.InvalidP2mrProgram;
                try vm.push(leaf_script[pc .. pc + n]);
                pc += n;
            },
            .OP_PUSHDATA2 => {
                if (pc + 2 > leaf_script.len) return ScriptError.InvalidP2mrProgram;
                const n: usize = std.mem.readInt(u16, leaf_script[pc..][0..2], .little);
                pc += 2;
                if (pc + n > leaf_script.len) return ScriptError.InvalidP2mrProgram;
                try vm.push(leaf_script[pc .. pc + n]);
                pc += n;
            },
            .OP_DUP => {
                if (vm.depth == 0) return ScriptError.StackUnderflow;
                try vm.push(vm.stack[vm.depth - 1].slice());
            },
            .OP_EQUAL, .OP_EQUALVERIFY => {
                const b = try vm.pop();
                const a = try vm.pop();
                const equal = std.mem.eql(u8, a.slice(), b.slice());
                if (op == .OP_EQUALVERIFY) {
                    if (!equal) return ScriptError.EvalFalse;
                } else {
                    try vm.push(if (equal) &[_]u8{0x01} else &[_]u8{0x00});
                }
            },
            .OP_VERIFY => {
                const top = try vm.pop();
                if (!top.isTrue()) return ScriptError.EvalFalse;
            },
            .OP_SHAKE256 => {
                const data = try vm.pop();
                var h = Shake256.init(.{});
                h.update(data.slice());
                var digest: [32]u8 = undefined;
                h.squeeze(&digest);
                try vm.push(&digest);
            },
            .OP_CHECKSIG_MLDSA => {
                vm.sigop_weight_used += 10;
                if (vm.sigop_weight_used > MAX_SIGOP_WEIGHT) return ScriptError.SigOpBudgetExceeded;

                const pk = try vm.pop();
                const sig = try vm.pop();
                if (pk.len != mldsa.PUBLIC_KEY_BYTES) return ScriptError.InvalidPublicKeyLength;
                if (sig.len != mldsa.SIGNATURE_BYTES) return ScriptError.InvalidSignatureLength;

                if (!mldsa.verify(sig.slice(), sighash, pk.slice())) {
                    return ScriptError.SignatureVerificationFailed;
                }
                try vm.push(&[_]u8{0x01});
            },
            .OP_CHECKSIG_SLH => {
                vm.sigop_weight_used += 40;
                if (vm.sigop_weight_used > MAX_SIGOP_WEIGHT) return ScriptError.SigOpBudgetExceeded;

                const pk = try vm.pop();
                const sig = try vm.pop();
                if (pk.len != slhdsa.PUBLIC_KEY_BYTES) return ScriptError.InvalidPublicKeyLength;
                if (sig.len != slhdsa.SIGNATURE_BYTES) return ScriptError.InvalidSignatureLength;

                if (!slhdsa.verify(sig.slice(), sighash, pk.slice())) {
                    return ScriptError.SignatureVerificationFailed;
                }
                try vm.push(&[_]u8{0x01});
            },
            else => return ScriptError.DisabledOpcode,
        }
    }

    if (vm.depth != 1 or !vm.stack[0].isTrue()) {
        return ScriptError.CleanStackViolation;
    }
}
