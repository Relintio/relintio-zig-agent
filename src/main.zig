const std = @import("std");

pub const AgentConfig = struct {
    license_key: []const u8,
    api_url: []const u8 = "https://api.relintio.com/v1",
    domain: []const u8 = "",
    sync_interval_seconds: u32 = 10,
};

pub const WafRule = struct {
    type: []const u8,
    pattern: []const u8,
    condition: []const u8,
    score: i32,
    action: []const u8,
};

pub const WafResult = struct {
    score: i32,
    action: []const u8,
};

pub const Agent = struct {
    allocator: std.mem.Allocator,
    config: AgentConfig,
    rules: std.ArrayList(WafRule),
    rules_lock: std.Thread.Mutex,
    client_lock: std.Thread.Mutex,
    state_lock: std.Thread.Mutex,
    client: std.http.Client,
    sync_thread: ?std.Thread = null,
    running: bool = false,

    pub fn init(allocator: std.mem.Allocator, config: AgentConfig) !Agent {
        return Agent{
            .allocator = allocator,
            .config = config,
            .rules = std.ArrayList(WafRule).init(allocator),
            .rules_lock = .{},
            .client_lock = .{},
            .state_lock = .{},
            .client = .{ .allocator = allocator },
        };
    }

    pub fn deinit(self: *Agent) void {
        self.state_lock.lock();
        self.running = false;
        self.state_lock.unlock();
        if (self.sync_thread) |t| {
            t.join();
        }
        self.rules_lock.lock();
        defer self.rules_lock.unlock();
        for (self.rules.items) |rule| {
            self.allocator.free(rule.type);
            self.allocator.free(rule.pattern);
            self.allocator.free(rule.condition);
            self.allocator.free(rule.action);
        }
        self.rules.deinit();
        self.client_lock.lock();
        self.client.deinit();
        self.client_lock.unlock();
    }

    pub fn startSync(self: *Agent) !void {
        self.state_lock.lock();
        defer self.state_lock.unlock();
        if (self.running) return;
        self.running = true;
        self.sync_thread = std.Thread.spawn(.{}, syncLoop, .{self}) catch |err| {
            self.running = false;
            return err;
        };
    }

    fn syncLoop(self: *Agent) void {
        var failures: u5 = 0;
        while (self.isRunning()) {
            if (self.syncRules()) |_| {
                failures = 0;
            } else |_| {
                if (failures < 5) failures += 1;
            }
            const multiplier: u32 = @as(u32, 1) << failures;
            const base = @min(@max(self.config.sync_interval_seconds, 10) * multiplier, 300);
            const jitter = std.crypto.random.intRangeAtMost(u32, 80, 120);
            const delay = @max((base * jitter) / 100, 8);
            var waited: u32 = 0;
            while (waited < delay and self.isRunning()) : (waited += 1) {
                std.time.sleep(std.time.ns_per_s);
            }
        }
    }

    fn isRunning(self: *Agent) bool {
        self.state_lock.lock();
        defer self.state_lock.unlock();
        return self.running;
    }

    pub fn syncRules(self: *Agent) !void {
        self.client_lock.lock();
        defer self.client_lock.unlock();

        const uri_buf = try std.fmt.allocPrint(self.allocator, "{s}/agent/verify", .{std.mem.trimRight(u8, self.config.api_url, "/")});
        defer self.allocator.free(uri_buf);
        const uri = try std.Uri.parse(uri_buf);

        const VerifyPayload = struct {
            license_key: []const u8,
            domain: []const u8,
            protocol_version: u8 = 1,
            agent_kind: []const u8 = "zig",
            agent_version: []const u8 = "0.1.1",
            capabilities: [2][]const u8 = .{ "custom_rules", "telemetry" },
        };
        var body_buf = std.ArrayList(u8).init(self.allocator);
        defer body_buf.deinit();
        try std.json.stringify(VerifyPayload{
            .license_key = self.config.license_key,
            .domain = self.config.domain,
        }, .{}, body_buf.writer());

        var server_header_buffer: [1024]u8 = undefined;
        var req = try self.client.open(.POST, uri, .{
            .server_header_buffer = &server_header_buffer,
            .headers = .{
                .content_type = .{ .override = "application/json" },
            },
        });
        defer req.deinit();

        req.transfer_encoding = .{ .content_length = body_buf.items.len };
        try req.send();
        try req.writeAll(body_buf.items);
        try req.finish();
        try req.wait();

        if (req.response.status == .ok) {
            const body = try req.reader().readAllAlloc(self.allocator, 1024 * 1024);
            defer self.allocator.free(body);

            var parsed = try std.json.parseFromSlice(struct { rules: []WafRule }, self.allocator, body, .{ .ignore_unknown_fields = true });
            defer parsed.deinit();

            self.rules_lock.lock();
            defer self.rules_lock.unlock();

            // Clear old rules
            for (self.rules.items) |rule| {
                self.allocator.free(rule.type);
                self.allocator.free(rule.pattern);
                self.allocator.free(rule.condition);
                self.allocator.free(rule.action);
            }
            self.rules.clearRetainingCapacity();

            // Clone new rules
            for (parsed.value.rules) |rule| {
                try self.rules.append(WafRule{
                    .type = try self.allocator.dupe(u8, rule.type),
                    .pattern = try self.allocator.dupe(u8, rule.pattern),
                    .condition = try self.allocator.dupe(u8, rule.condition),
                    .score = rule.score,
                    .action = try self.allocator.dupe(u8, rule.action),
                });
            }
        }
    }

    pub fn checkRequest(self: *Agent, ip: []const u8, user_agent: []const u8, path: []const u8) WafResult {
        self.rules_lock.lock();
        defer self.rules_lock.unlock();

        var score: i32 = 0;
        var action: []const u8 = "allow";

        for (self.rules.items) |rule| {
            var matched = false;
            if (std.mem.eql(u8, rule.type, "ip")) {
                matched = self.matchValue(ip, rule.pattern, rule.condition);
            } else if (std.mem.eql(u8, rule.type, "user_agent")) {
                matched = self.matchValue(user_agent, rule.pattern, rule.condition);
            } else if (std.mem.eql(u8, rule.type, "path")) {
                matched = self.matchValue(path, rule.pattern, rule.condition);
            }

            if (matched) {
                score += rule.score;
                if (std.mem.eql(u8, rule.action, "block")) {
                    action = "block";
                } else if (std.mem.eql(u8, rule.action, "challenge") and !std.mem.eql(u8, action, "block")) {
                    action = "challenge";
                }
            }
        }

        if (score >= 100) {
            action = "block";
        } else if (score >= 50 and !std.mem.eql(u8, action, "block")) {
            action = "challenge";
        }

        return WafResult{ .score = score, .action = action };
    }

    pub fn sendTelemetry(self: *Agent, ip: []const u8, user_agent: []const u8, path: []const u8, result: WafResult) void {
        const TelemetryPayload = struct {
            license_key: []const u8,
            ip: []const u8,
            user_agent: []const u8,
            path: []const u8,
            risk_score: i32,
            action: []const u8,
            reason_code: []const u8 = "sdk_rule",
            protocol_version: u8 = 1,
            agent_kind: []const u8 = "zig",
            agent_version: []const u8 = "0.1.1",
        };

        const payload = TelemetryPayload{
            .license_key = self.config.license_key,
            .ip = ip,
            .user_agent = user_agent,
            .path = path,
            .risk_score = @max(0, @min(100, result.score)),
            .action = if (std.mem.eql(u8, result.action, "allow")) "ALLOW" else if (std.mem.eql(u8, result.action, "challenge")) "CHALLENGE" else "BLOCK",
        };

        self.postTelemetry(payload) catch {};
    }

    fn postTelemetry(self: *Agent, payload: anytype) !void {
        self.client_lock.lock();
        defer self.client_lock.unlock();

        const uri_buf = try std.fmt.allocPrint(self.allocator, "{s}/agent/log", .{std.mem.trimRight(u8, self.config.api_url, "/")});
        defer self.allocator.free(uri_buf);
        const uri = try std.Uri.parse(uri_buf);

        var body_buf = std.ArrayList(u8).init(self.allocator);
        defer body_buf.deinit();
        try std.json.stringify(payload, .{}, body_buf.writer());

        var server_header_buffer: [1024]u8 = undefined;
        var req = try self.client.open(.POST, uri, .{
            .server_header_buffer = &server_header_buffer,
            .headers = .{ .content_type = .{ .override = "application/json" } },
        });
        defer req.deinit();

        req.transfer_encoding = .{ .content_length = body_buf.items.len };
        try req.send();
        try req.writeAll(body_buf.items);
        try req.finish();
        try req.wait();
    }

    fn matchValue(self: *Agent, val: []const u8, pattern: []const u8, condition: []const u8) bool {
        _ = self;
        if (std.mem.eql(u8, condition, "equals")) {
            return std.mem.eql(u8, val, pattern);
        } else if (std.mem.eql(u8, condition, "contains")) {
            return std.ascii.indexOfIgnoreCase(val, pattern) != null;
        }
        return std.ascii.indexOfIgnoreCase(val, pattern) != null;
    }
};

test "Waf check engine basic match" {
    const allocator = std.testing.allocator;
    var agent = try Agent.init(allocator, .{ .license_key = "test_key" });
    defer agent.deinit();

    // Inject test rule
    try agent.rules.append(WafRule{
        .type = try allocator.dupe(u8, "path"),
        .pattern = try allocator.dupe(u8, "/admin"),
        .condition = try allocator.dupe(u8, "contains"),
        .score = 60,
        .action = try allocator.dupe(u8, "challenge"),
    });

    const res = agent.checkRequest("127.0.0.1", "Mozilla", "/admin/settings");
    try std.testing.expect(res.score == 60);
    try std.testing.expect(std.mem.eql(u8, res.action, "challenge"));
}
