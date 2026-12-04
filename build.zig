const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Main node daemon / CLI binary
    const exe = b.addExecutable(.{
        .name = "pqbtc",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "pqbtc", .module = core_mod },
            },
        }),
    });
    b.installArtifact(exe);

    // Offline Bitcoin UTXO STARK claim prover CLI
    const claim_cli = b.addExecutable(.{
        .name = "pqbtc-claim",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/claim_prover.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "pqbtc", .module = core_mod },
            },
        }),
    });
    b.installArtifact(claim_cli);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run the pqbtc node CLI");
    run_step.dependOn(&run_cmd.step);

    // Deterministic consensus & cryptography test suite
    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/consensus_vectors.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "pqbtc", .module = core_mod },
            },
        }),
    });

    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run consensus, ASERT, P2MR, and FRI STARK unit tests");
    test_step.dependOn(&run_tests.step);
}
