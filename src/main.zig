const std = @import("std");

pub const AgentConfig = struct {
    license_key: []const u8,
    api_url: []const u8 = "https://api.relintio.com/api",
    sync_interval_seconds: u32 = 60,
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
    client: std.http.Client,
    sync_thread: ?std.Thread = null,
    running: bool = false,

    pub fn init(allocator: std.mem.Allocator, config: AgentConfig) !Agent {
        return Agent{
            .allocator = allocator,
            .config = config,
            .rules = std.ArrayList(WafRule).init(allocator),
            .rules_lock = .{},
            .client = std.http.Client.init(allocator),
        };
    }

    pub fn deinit(self: *Agent) void {
        self.running = false;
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
        self.client.deinit();
    }

    pub fn startSync(self: *Agent) !void {
        self.running = true;
        self.sync_thread = try std.Thread.spawn(.{}, syncLoop, .{self});
    }

    fn syncLoop(self: *Agent) void {
        while (self.running) {
            self.syncRules() catch {};
            std.time.sleep(self.config.sync_interval_seconds * std.time.ns_per_s);
        }
    }

    pub fn syncRules(self: *Agent) !void {
        var uri_buf = try std.fmt.allocPrint(self.allocator, "{s}/rules/sync", .{self.config.api_url});
        defer self.allocator.free(uri_buf);
        const uri = try std.Uri.parse(uri_buf);

        var server_header_buffer: [1024]u8 = undefined;
        var req = try self.client.open(.GET, uri, .{
            .server_header_buffer = &server_header_buffer,
            .headers = .{
                .authorization = .{ .override = try std.fmt.allocPrint(self.allocator, "Bearer {s}", .{self.config.license_key}) },
            },
        });
        defer req.deinit();
        // Clean up the authorization string allocated for the call
        self.allocator.free(req.headers.authorization.?.override);

        try req.send();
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
            ip: []const u8,
            user_agent: []const u8,
            path: []const u8,
            score: i32,
            action: []const u8,
            timestamp: i64,
        };

        const payload = TelemetryPayload{
            .ip = ip,
            .user_agent = user_agent,
            .path = path,
            .score = result.score,
            .action = result.action,
            .timestamp = std.time.timestamp(),
        };

        // Telemetry is fire-and-forget in a background execution (we spawn a thread to avoid blocking request pipelines)
        _ = std.Thread.spawn(.{}, struct {
            fn run(agent_ref: *Agent, p: TelemetryPayload) void {
                var uri_buf = agent_ref.allocator.allocPrint("{s}/telemetry/log", .{agent_ref.config.api_url}) catch return;
                defer agent_ref.allocator.free(uri_buf);
                const uri = std.Uri.parse(uri_buf) catch return;

                var body_buf = std.ArrayList(u8).init(agent_ref.allocator);
                defer body_buf.deinit();
                std.json.stringify(p, .{}, body_buf.writer()) catch return;

                var server_header_buffer: [1024]u8 = undefined;
                var req = agent_ref.client.open(.POST, uri, .{
                    .server_header_buffer = &server_header_buffer,
                    .headers = .{
                        .authorization = .{ .override = agent_ref.allocator.allocPrint("Bearer {s}", .{agent_ref.config.license_key}) catch return },
                        .content_type = .{ .override = "application/json" },
                    },
                }) catch return;
                defer req.deinit();
                agent_ref.allocator.free(req.headers.authorization.?.override);

                req.transfer_encoding = .{ .content_length = body_buf.items.len };
                req.send() catch return;
                req.writeAll(body_buf.items) catch return;
                req.finish() catch return;
                req.wait() catch return;
            }
        }.run, .{ self, payload }) catch {};
    }

    private fn matchValue(self: *Agent, val: []const u8, pattern: []const u8, condition: []const u8) bool {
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
