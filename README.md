# Relintio WAF Protection Agent SDK (Zig)

Official WAF client agent module for the Zig programming language. Compatible with Zig 0.13.x.

## Installation

Add the dependency to your `build.zig.zon` manifest:

```zig
.{
    .name = "my-app",
    .version = "0.1.0",
    .dependencies = .{
        .relintio = .{
            .url = "https://github.com/Relintio/relintio-zig-agent/archive/refs/tags/v0.1.0.tar.gz",
            // Run `zig build` to get the correct hash and fill it here
            .hash = "1220...",
        },
    },
    .paths = .{ "" },
}
```

## Dashboard Deployment Workflow

1. Open **Dashboard → Deployment**, select **Zig**, and download the prepared starter.
2. Merge the package dependency and run request assessment before protected handler logic.
3. Restart the binary, then open one public HTTP endpoint.
4. Enter that exact URL or public IP endpoint in Relintio and select **Verify target**.

The SDK reports runtime kind `zig` and its version during rule synchronization. Policy revisions are received automatically.

Import it inside your `build.zig` script:

```zig
const relintio = b.dependency("relintio", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("relintio", relintio.module("relintio"));
```

## Features

- **Rules Syncer:** Spawns a background thread to sync rules with the Relintio console keylessly.
- **Fast Local Match:** In-memory, lock-guarded request validation.
- **Safe Telemetry:** Telemetry shares a serialized HTTP client path with rule synchronization.

## Usage

```zig
const std = @import("std");
const relintio = @import("relintio");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // 1. Initialize Relintio Agent
    var agent = try relintio.Agent.init(allocator, .{
        .license_key = "YOUR_LICENSE_KEY",
        .domain = "example.com",
        .api_url = "https://api.relintio.com/v1",
        .sync_interval_seconds = 10,
    });
    defer agent.deinit();

    // 2. Start background thread sync
    try agent.startSync();

    // 3. Intercept and validate request parameters
    const client_ip = "192.168.1.100";
    const user_agent = "BadBot v1.0";
    const request_path = "/api/admin/delete";

    const result = agent.checkRequest(client_ip, user_agent, request_path);
    agent.sendTelemetry(client_ip, user_agent, request_path, result);

    if (std.mem.eql(u8, result.action, "block")) {
        std.log.info("Request blocked (Score: {d})", .{result.score});
    } else if (std.mem.eql(u8, result.action, "challenge")) {
        std.log.info("Security challenge overlay required (Score: {d})", .{result.score});
    } else {
        std.log.info("Request allowed", .{});
    }
}
```
