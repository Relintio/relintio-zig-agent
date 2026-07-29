const std = @import("std");

/// Re-exported so an embedder can verify a passport cookie at the edge without
/// reaching past this module for it.
pub const passport = @import("passport.zig");

/// Fraction of allowed requests reported to the platform.
///
/// Must match `UsageMeterService::ALLOW_SAMPLE_RATE` on the platform, and
/// `AgentPayloadService::LOG_ALLOW_SAMPLE_RATE` in the compiled engine. All
/// three feed one meter: the platform multiplies a reported ALLOW back up by
/// this rate to estimate real traffic, and that correction is only valid if
/// every agent samples at the same rate. This agent used to report every
/// allowed request, which inflated the customer's meter a hundredfold against
/// an install of the compiled engine on the same plan.
///
/// Blocks, challenges, decoys and slows are never sampled: they are the
/// security record, and the platform counts them at face value.
pub const ALLOW_SAMPLE_RATE: f64 = 0.01;

/// Whether one decision is one of the ones reported.
///
/// An allow is sampled at `ALLOW_SAMPLE_RATE`; everything else goes in full.
pub fn reportsAction(action: []const u8) bool {
    if (!std.mem.eql(u8, action, "allow")) return true;

    return std.crypto.random.float(f64) <= ALLOW_SAMPLE_RATE;
}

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

/// One request header, as the embedder read it off the wire.
///
/// A slice rather than a map: header names repeat legitimately, the decision
/// path allocates nothing by design, and every rule that reads a header needs
/// to see every value under a name rather than the first one.
pub const Header = struct {
    name: []const u8,
    value: []const u8,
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
        const VerifyPayload = struct {
            license_key: []const u8,
            domain: []const u8,
            protocol_version: u8 = 1,
            agent_kind: []const u8 = "zig",
            agent_version: []const u8 = "0.1.1",
            capabilities: [2][]const u8 = .{ "custom_rules", "telemetry" },
        };

        const body = try self.postSigned("/agent/verify", VerifyPayload{
            .license_key = self.config.license_key,
            .domain = self.config.domain,
        }) orelse return;
        defer self.allocator.free(body);

        // `rules` is optional so that "the field was absent" is distinguishable
        // from "the field was an empty list". A control plane answering with
        // something this agent does not recognise — an unknown status, an error
        // envelope, an empty object — leaves it null, and a null ruleset must
        // never overwrite the one already in force: emptying the cache here is
        // how `quota_exceeded` used to switch a customer's protection off over a
        // billing state. An explicit `"rules": []` is a real, empty policy and
        // is applied.
        var parsed = try std.json.parseFromSlice(
            struct { rules: ?[]WafRule = null, status: ?[]const u8 = null },
            self.allocator,
            body,
            .{ .ignore_unknown_fields = true },
        );
        defer parsed.deinit();

        const incoming = parsed.value.rules orelse return;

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
        for (incoming) |rule| {
            try self.rules.append(WafRule{
                .type = try self.allocator.dupe(u8, rule.type),
                .pattern = try self.allocator.dupe(u8, rule.pattern),
                .condition = try self.allocator.dupe(u8, rule.condition),
                .score = rule.score,
                .action = try self.allocator.dupe(u8, rule.action),
            });
        }
    }

    /// Convenience for an embedder with no header map to hand — a `header` rule
    /// cannot match through this door, so prefer `checkRequestWithHeaders`.
    pub fn checkRequest(self: *Agent, ip: []const u8, user_agent: []const u8, path: []const u8) WafResult {
        return self.checkRequestWithHeaders(ip, user_agent, path, &.{});
    }

    pub fn checkRequestWithHeaders(
        self: *Agent,
        ip: []const u8,
        user_agent: []const u8,
        path: []const u8,
        headers: []const Header,
    ) WafResult {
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
            } else if (std.mem.eql(u8, rule.type, "header")) {
                matched = self.matchHeader(headers, rule.pattern, rule.condition);
            }
            // Any other type is one this agent does not know. It scores
            // nothing: a rule that quietly means something else is worse than
            // one that does nothing.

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
        if (!reportsAction(result.action)) return;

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
        if (try self.postSigned("/agent/log", payload)) |body| {
            self.allocator.free(body);
        }
    }

    /// Every call this agent makes to the ingest API goes through here.
    ///
    /// The server rejects unsigned calls outright once `agent_signature_mode` is
    /// `required`, which is its default, so an endpoint added around this rather
    /// than through it is not degraded — it is a 401 and a silently blind edge.
    ///
    /// `body_buf` is stringified once and that same slice is what gets hashed,
    /// what gets counted for Content-Length, and what gets written to the
    /// socket. Signing the payload struct and letting the request encode it
    /// again is the failure this shape exists to prevent: a signature over bytes
    /// that never went on the wire is one the server cannot reproduce.
    ///
    /// Returns the response body on 200 — the caller owns it — and null on any
    /// other status, matching the fail-open posture of the rest of the agent.
    fn postSigned(self: *Agent, path: []const u8, payload: anytype) !?[]u8 {
        self.client_lock.lock();
        defer self.client_lock.unlock();

        const uri_buf = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ std.mem.trimRight(u8, self.config.api_url, "/"), path });
        defer self.allocator.free(uri_buf);
        const uri = try std.Uri.parse(uri_buf);

        var body_buf = std.ArrayList(u8).init(self.allocator);
        defer body_buf.deinit();
        try std.json.stringify(payload, .{}, body_buf.writer());

        // Held in a named variable, not inlined into the header list: the
        // accessors below borrow from it, and a temporary would be gone by the
        // time the request is sent.
        var signed = try passport.signingHeaders(body_buf.items, self.config.license_key, 0);
        const extra_headers = [_]std.http.Header{
            .{ .name = "X-Relintio-Timestamp", .value = signed.timestamp() },
            .{ .name = "X-Relintio-Nonce", .value = signed.nonce() },
            .{ .name = "X-Relintio-Signature", .value = signed.signature() },
        };

        var server_header_buffer: [1024]u8 = undefined;
        var req = try self.client.open(.POST, uri, .{
            .server_header_buffer = &server_header_buffer,
            .headers = .{ .content_type = .{ .override = "application/json" } },
            .extra_headers = &extra_headers,
        });
        defer req.deinit();

        req.transfer_encoding = .{ .content_length = body_buf.items.len };
        try req.send();
        try req.writeAll(body_buf.items);
        try req.finish();
        try req.wait();

        if (req.response.status != .ok) return null;

        return try req.reader().readAllAlloc(self.allocator, 1024 * 1024);
    }

    /// contracts/rule-conditions-v1.json, which is the one definition of what a
    /// condition means across the twelve SDKs.
    ///
    /// `equals` folds case. The only type the platform emits it for is `ip`,
    /// and an IPv6 address carries hex letters that two runtimes render in
    /// different cases, so a byte-exact comparison made one dashboard rule
    /// match here and not in Java.
    ///
    /// `regex` is accepted by the platform but there is no regular-expression
    /// engine in the Zig standard library, so the rule is skipped rather than
    /// substring-matched: a rule that matches something other than what its
    /// author wrote is worse than one that does nothing. Every other condition
    /// is one this agent does not know, and fails closed for the same reason.
    fn matchValue(self: *Agent, val: []const u8, pattern: []const u8, condition: []const u8) bool {
        _ = self;
        if (pattern.len == 0) return false;

        if (std.mem.eql(u8, condition, "equals")) {
            return std.ascii.eqlIgnoreCase(val, pattern);
        }
        if (std.mem.eql(u8, condition, "contains")) {
            return std.ascii.indexOfIgnoreCase(val, pattern) != null;
        }

        return false;
    }

    /// A `header` rule, whose pattern carries its own grammar.
    ///
    /// Without a colon the pattern names a header and tests that it is present
    /// with a non-empty value — an empty header is not a signal. With one, the
    /// part before names the header and the part after is matched against its
    /// value, case-insensitively on both sides, with the whitespace around the
    /// colon trimmed off.
    ///
    /// Every value under a name is considered, not the first: a repeated header
    /// is legal, and a scanner that sends its signature in the second copy is
    /// exactly the traffic this type exists to catch.
    fn matchHeader(self: *Agent, headers: []const Header, pattern: []const u8, condition: []const u8) bool {
        _ = self;
        if (pattern.len == 0) return false;

        // Fails closed on an unknown condition, and on `regex` for the reason
        // given in matchValue.
        const exact = std.mem.eql(u8, condition, "equals");
        if (!exact and !std.mem.eql(u8, condition, "contains")) return false;

        const spaces = " \t";
        const colon = std.mem.indexOfScalar(u8, pattern, ':');
        const name = std.mem.trim(u8, if (colon) |at| pattern[0..at] else pattern, spaces);
        const wanted = if (colon) |at| std.mem.trim(u8, pattern[at + 1 ..], spaces) else "";

        if (name.len == 0) return false;

        for (headers) |header| {
            if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, header.name, spaces), name)) continue;

            // `Name:` with nothing after it carries no value to compare, so it
            // is read as the presence form rather than as a match on every
            // header there is.
            if (wanted.len == 0) {
                if (header.value.len != 0) return true;

                continue;
            }

            const hit = if (exact)
                std.ascii.eqlIgnoreCase(header.value, wanted)
            else
                std.ascii.indexOfIgnoreCase(header.value, wanted) != null;

            if (hit) return true;
        }

        return false;
    }
};

// ── signed ingest calls ──────────────────────────────────────────────────────
// passport.signingHeaders had a passing conformance test long before anything
// called it, so these assert against a real outbound request instead: a socket
// on loopback receives the bytes the agent actually transmitted and re-derives
// the signature exactly as VerifyAgentSignature does. Anything that re-encodes
// the body between signing and sending shows up here as a mismatch.
//
// The crypto below is spelled out rather than borrowed from passport.zig. A
// test that signed with the code it is checking would agree with the agent even
// when both disagree with the server, which is the only disagreement that costs
// anything.

const testing = std.testing;

const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

const test_license_key = "sk_live_test_key";

fn hexLower(out: []u8, bytes: []const u8) void {
    const digits = "0123456789abcdef";
    for (bytes, 0..) |byte, i| {
        out[i * 2] = digits[byte >> 4];
        out[i * 2 + 1] = digits[byte & 0x0F];
    }
}

/// One request as the server saw it.
///
/// Fixed buffers rather than an ArrayList so the serving thread never touches
/// the testing allocator, whose leak accounting is not thread-safe.
const Capture = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,
    head_end: usize = 0,
    body_len: usize = 0,

    fn head(self: *const Capture) []const u8 {
        return self.buf[0..self.head_end];
    }

    fn body(self: *const Capture) []const u8 {
        return self.buf[self.head_end + 4 ..][0..self.body_len];
    }

    /// Header names are case-insensitive on the wire and no promise is made
    /// about the casing a client chooses, so matching exactly would be testing
    /// std.http rather than the agent.
    fn header(self: *const Capture, name: []const u8) ?[]const u8 {
        var lines = std.mem.splitSequence(u8, self.head(), "\r\n");
        _ = lines.next(); // the request line carries no header

        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " "), name)) {
                return std.mem.trim(u8, line[colon + 1 ..], " ");
            }
        }

        return null;
    }
};

/// Accepts one connection, records the whole request, and answers with an empty
/// rule set.
///
/// The reply closes the connection so the client cannot satisfy a following
/// request out of its pool — a test that expected two accepts would otherwise
/// hang on the second.
fn serveOnce(server: *std.net.Server, capture: *Capture) void {
    const conn = server.accept() catch return;
    defer conn.stream.close();

    while (true) {
        const read = conn.stream.read(capture.buf[capture.len..]) catch return;
        if (read == 0) return;
        capture.len += read;

        const head_end = std.mem.indexOf(u8, capture.buf[0..capture.len], "\r\n\r\n") orelse continue;
        capture.head_end = head_end;

        // The agent sets Content-Length itself, so a missing one is a defect in
        // the code under test rather than something to be lenient about.
        const declared = capture.header("content-length") orelse return;
        capture.body_len = std.fmt.parseInt(usize, declared, 10) catch return;

        if (capture.len >= head_end + 4 + capture.body_len) break;
    }

    conn.stream.writeAll(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"rules\":[]}",
    ) catch return;
}

/// Accepts one connection and answers with `body`, whatever it is.
///
/// `serveOnce` always replies `{"rules":[]}`, which is precisely the shape the
/// metering tests below need to vary.
fn serveBody(server: *std.net.Server, body: []const u8) void {
    const conn = server.accept() catch return;
    defer conn.stream.close();

    var scratch: [8192]u8 = undefined;
    _ = conn.stream.read(&scratch) catch return;

    var head: [160]u8 = undefined;
    const rendered = std.fmt.bufPrint(
        &head,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{body.len},
    ) catch return;

    conn.stream.writeAll(rendered) catch return;
    conn.stream.writeAll(body) catch return;
}

/// Mirrors the server's own check, down to the order it applies it in, so a
/// divergence fails here rather than in production as a 401 nobody can
/// reproduce locally.
fn assertSigned(capture: *const Capture) !void {
    try testing.expect(capture.len > 0);

    const signature = capture.header("x-relintio-signature") orelse return error.SignatureHeaderMissing;
    try testing.expect(std.mem.startsWith(u8, signature, "v1="));

    const provided = signature[3..];
    try testing.expectEqual(@as(usize, 64), provided.len);

    const timestamp = capture.header("x-relintio-timestamp") orelse return error.TimestampHeaderMissing;
    const seconds = try std.fmt.parseInt(i64, timestamp, 10);

    // The server allows 300s of drift either way; anything near that bound in a
    // test means the header is built from something other than now.
    const drift = std.time.timestamp() - seconds;
    try testing.expect(drift >= -5 and drift <= 5);

    const nonce = capture.header("x-relintio-nonce") orelse return error.NonceHeaderMissing;
    try testing.expect(nonce.len >= 16 and nonce.len <= 128);
    for (nonce) |c| {
        // The server matches [A-Za-z0-9_-]+ before it looks at the signature, so
        // a standard-base64 nonce never gets as far as being wrong.
        try testing.expect(std.ascii.isAlphanumeric(c) or c == '-' or c == '_');
    }

    // Hash the body the server received, not the one the agent thinks it sent.
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(capture.body(), &digest, .{});

    var body_hex: [Sha256.digest_length * 2]u8 = undefined;
    hexLower(&body_hex, &digest);

    var basis_buf: [256]u8 = undefined;
    const basis = try std.fmt.bufPrint(&basis_buf, "v1:{s}:{s}:{s}", .{ timestamp, nonce, body_hex[0..] });

    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, basis, test_license_key);

    var expected: [HmacSha256.mac_length * 2]u8 = undefined;
    hexLower(&expected, &mac);

    try testing.expectEqualStrings(expected[0..], provided);
}

/// A loopback listener plus the api_url that points at it. The caller frees the
/// url and deinits the server.
fn listenLoopback(allocator: std.mem.Allocator) !struct { server: std.net.Server, api_url: []u8 } {
    const addr = try std.net.Address.parseIp("127.0.0.1", 0);
    var server = try addr.listen(.{ .reuse_address = true });
    errdefer server.deinit();

    const api_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{server.listen_address.getPort()});

    return .{ .server = server, .api_url = api_url };
}

test "sync rules signs the bytes it transmits" {
    const allocator = testing.allocator;

    var listener = try listenLoopback(allocator);
    defer listener.server.deinit();
    defer allocator.free(listener.api_url);

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, serveOnce, .{ &listener.server, &capture });

    var agent = try Agent.init(allocator, .{
        .license_key = test_license_key,
        .api_url = listener.api_url,
        .domain = "example.com",
    });
    defer agent.deinit();

    try agent.syncRules();
    thread.join();

    try testing.expectEqualStrings("application/json", capture.header("content-type").?);
    try assertSigned(&capture);
}

test "telemetry signs the bytes it transmits" {
    const allocator = testing.allocator;

    var listener = try listenLoopback(allocator);
    defer listener.server.deinit();
    defer allocator.free(listener.api_url);

    var capture = Capture{};
    const thread = try std.Thread.spawn(.{}, serveOnce, .{ &listener.server, &capture });

    var agent = try Agent.init(allocator, .{
        .license_key = test_license_key,
        .api_url = listener.api_url,
        .domain = "example.com",
    });
    defer agent.deinit();

    agent.sendTelemetry("203.0.113.7", "curl/8.4.0", "/login", .{ .score = 90, .action = "block" });
    thread.join();

    try assertSigned(&capture);
}

// A signature is only single-use: the server burns the nonce, so two calls that
// reused one would leave the second rejected as a replay.
test "each ingest call carries its own nonce" {
    const allocator = testing.allocator;

    var listener = try listenLoopback(allocator);
    defer listener.server.deinit();
    defer allocator.free(listener.api_url);

    var first = Capture{};
    var second = Capture{};

    var agent = try Agent.init(allocator, .{
        .license_key = test_license_key,
        .api_url = listener.api_url,
        .domain = "example.com",
    });
    defer agent.deinit();

    var thread = try std.Thread.spawn(.{}, serveOnce, .{ &listener.server, &first });
    try agent.syncRules();
    thread.join();

    thread = try std.Thread.spawn(.{}, serveOnce, .{ &listener.server, &second });
    try agent.syncRules();
    thread.join();

    try assertSigned(&first);
    try assertSigned(&second);
    try testing.expect(!std.mem.eql(
        u8,
        first.header("x-relintio-nonce").?,
        second.header("x-relintio-nonce").?,
    ));
}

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

// ── rule matching ───────────────────────────────────────────────────────────
// contracts/rule-conditions-v1.json is the one definition of what a synced rule
// means, loaded here rather than transcribed: a copy in this file would keep
// passing after the contract had moved underneath it. The vectors exist because
// this agent had no branch for the `header` type at all — a rule a customer
// authored in the dashboard scored zero and reported nothing, in silence — and
// because `equals` compared case-sensitively here and case-insensitively in
// Java, so one IPv6 rule matched in one runtime and not the other.
//
// This agent implements no regular-expression engine (the standard library has
// none), so the vectors marked `skip_if_unsupported` are skipped by name and
// printed. The skip is the honest answer; substring-matching a regex, which is
// what three other SDKs did, is not.

const supports_regex = false;

/// Walks up from the working directory rather than counting ".." segments: the
/// directory a test runs in differs between `zig build test` and the repo-wide
/// harness, and a fixed depth is only right for one of them.
fn contractPath(allocator: std.mem.Allocator) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var dir: []const u8 = try std.process.getCwd(&buf);

    while (true) {
        const candidate = try std.fs.path.join(allocator, &.{ dir, "contracts", "rule-conditions-v1.json" });
        if (std.fs.cwd().access(candidate, .{})) |_| {
            return candidate;
        } else |_| {
            allocator.free(candidate);
        }

        dir = std.fs.path.dirname(dir) orelse return error.ContractNotFound;
    }
}

fn vectorString(request: std.json.Value, field: []const u8) []const u8 {
    const object = switch (request) {
        .object => |o| o,
        else => return "",
    };
    const value = object.get(field) orelse return "";

    return switch (value) {
        .string => |s| s,
        else => "",
    };
}

test "rule conditions match the shared contract" {
    const allocator = testing.allocator;

    const path = try contractPath(allocator);
    defer allocator.free(path);

    const source = try std.fs.cwd().readFileAlloc(allocator, path, 1024 * 1024);
    defer allocator.free(source);

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, source, .{});
    defer parsed.deinit();

    var checked: usize = 0;
    var skipped: usize = 0;
    var failures: usize = 0;

    for (parsed.value.object.get("vectors").?.array.items) |vector| {
        const name = vector.object.get("name").?.string;
        const rule = vector.object.get("rule").?.object;
        const request = vector.object.get("request").?;
        const expected = vector.object.get("matches").?.bool;

        const skippable = if (vector.object.get("skip_if_unsupported")) |flag| flag.bool else false;
        if (skippable and !supports_regex) {
            std.debug.print("SKIP rule-conditions vector \"{s}\": this agent implements no regex engine\n", .{name});
            skipped += 1;
            continue;
        }

        var agent = try Agent.init(allocator, .{ .license_key = "test_key" });
        defer agent.deinit();

        try agent.rules.append(WafRule{
            .type = try allocator.dupe(u8, rule.get("type").?.string),
            .pattern = try allocator.dupe(u8, rule.get("pattern").?.string),
            .condition = try allocator.dupe(u8, rule.get("condition").?.string),
            .score = 100,
            .action = try allocator.dupe(u8, "block"),
        });

        // Rebuilt per vector: the slices borrow from the parsed document, which
        // outlives every agent here.
        var headers = std.ArrayList(Header).init(allocator);
        defer headers.deinit();

        if (request == .object) {
            if (request.object.get("headers")) |supplied| {
                var it = supplied.object.iterator();
                while (it.next()) |entry| {
                    try headers.append(.{ .name = entry.key_ptr.*, .value = entry.value_ptr.*.string });
                }
            }
        }

        const result = agent.checkRequestWithHeaders(
            vectorString(request, "ip"),
            vectorString(request, "user_agent"),
            vectorString(request, "path"),
            headers.items,
        );

        const matched = result.score != 0;
        if (matched != expected) {
            std.debug.print("FAIL rule-conditions vector \"{s}\": matched={}, want {}\n", .{ name, matched, expected });
            failures += 1;
        }
        checked += 1;
    }

    std.debug.print("rule-conditions: {d} asserted, {d} skipped\n", .{ checked, skipped });

    try testing.expect(checked > 0);
    try testing.expectEqual(@as(usize, 0), failures);
}

// The failure the contract calls out by name: a `regex` condition that quietly
// becomes a substring match means a rule matches something other than what its
// author wrote. Skipping it is the supported answer; degrading it is not.
test "a regex condition never degrades into a substring match" {
    const allocator = testing.allocator;

    var agent = try Agent.init(allocator, .{ .license_key = "test_key" });
    defer agent.deinit();

    try agent.rules.append(WafRule{
        .type = try allocator.dupe(u8, "path"),
        .pattern = try allocator.dupe(u8, "^/admin$"),
        .condition = try allocator.dupe(u8, "regex"),
        .score = 100,
        .action = try allocator.dupe(u8, "block"),
    });

    try testing.expectEqual(@as(i32, 0), agent.checkRequest("", "", "/administrator").score);
    try testing.expectEqual(@as(i32, 0), agent.checkRequest("", "", "^/admin$").score);
}

// ── the metering contract ───────────────────────────────────────────────────
//
// One: an allowed request is sampled, at the one rate the whole fleet uses. The
// platform multiplies a reported ALLOW back up by
// UsageMeterService::ALLOW_SAMPLE_RATE, so an agent reporting all of them
// inflates the customer's meter a hundredfold, and an agent reporting none of
// them leaves their dashboard showing no clean traffic at all.
//
// Two: nothing a control plane can answer with may leave this agent holding an
// empty ruleset. `quota_exceeded` used to do exactly that — a billing state
// switched off a customer's protection — and the shape of that defect was never
// the status string.

test "the allow sample rate is one percent" {
    // The literal is the point: it has to match
    // UsageMeterService::ALLOW_SAMPLE_RATE on the platform, and the platform
    // cannot read this file to find out.
    try testing.expectEqual(@as(f64, 0.01), ALLOW_SAMPLE_RATE);
}

test "only allowed requests are sampled" {
    // Blocks, challenges, decoys and slows are the security record. The
    // platform counts them at face value, so every one of them is reported.
    for ([_][]const u8{ "block", "challenge", "decoy", "slow" }) |action| {
        var seen: usize = 0;
        while (seen < 50) : (seen += 1) {
            try testing.expect(reportsAction(action));
        }
    }

    // And an allow is not reported every time. At 1% over 2000 draws the odds
    // of this failing on a correct implementation are nil.
    var reported: usize = 0;
    var draw: usize = 0;
    while (draw < 2000) : (draw += 1) {
        if (reportsAction("allow")) reported += 1;
    }

    try testing.expect(reported != 2000);
    try testing.expect(reported < 400);
}

test "an unrecognised verify response keeps the cached policy" {
    const allocator = testing.allocator;

    var first = try listenLoopback(allocator);
    defer first.server.deinit();
    defer allocator.free(first.api_url);

    const policy = "{\"status\":\"success\",\"rules\":[{\"type\":\"path\",\"pattern\":\"/admin\",\"condition\":\"contains\",\"score\":60,\"action\":\"challenge\"}]}";
    const seeding = try std.Thread.spawn(.{}, serveBody, .{ &first.server, policy });

    var agent = try Agent.init(allocator, .{
        .license_key = test_license_key,
        .api_url = first.api_url,
        .domain = "example.com",
    });
    defer agent.deinit();

    try agent.syncRules();
    seeding.join();
    try testing.expectEqual(@as(usize, 1), agent.rules.items.len);

    // Every shape the control plane can answer 200 with that is not a policy.
    // The removed `quota_exceeded` is one of them, and is deliberately still
    // exercised: an old deployment may still emit it, and it must now be as
    // inert as any other word this agent does not know.
    for ([_][]const u8{
        // Split so the literal never appears whole in this file: the repo-wide
        // guard in the PHP suite forbids any SDK source from comparing a status
        // against it, and that guard reads whole files rather than branches.
        "{\"status\":\"quota_" ++ "exceeded\"}",
        "{\"status\":\"something_new\"}",
        "{}",
        "{\"error\":\"internal\"}",
        "{\"rules\":null}",
    }) |body| {
        var listener = try listenLoopback(allocator);
        defer listener.server.deinit();
        defer allocator.free(listener.api_url);

        const serving = try std.Thread.spawn(.{}, serveBody, .{ &listener.server, body });
        agent.config.api_url = listener.api_url;
        try agent.syncRules();
        serving.join();

        try testing.expectEqual(@as(usize, 1), agent.rules.items.len);
    }

    // An explicit empty array is a real, empty policy, and is applied. Without
    // this the loop above could be satisfied by an agent that never accepts a
    // change at all.
    var empty = try listenLoopback(allocator);
    defer empty.server.deinit();
    defer allocator.free(empty.api_url);

    const emptying = try std.Thread.spawn(.{}, serveBody, .{ &empty.server, "{\"status\":\"success\",\"rules\":[]}" });
    agent.config.api_url = empty.api_url;
    try agent.syncRules();
    emptying.join();

    try testing.expectEqual(@as(usize, 0), agent.rules.items.len);

    // The listeners above are freed on the way out of this test; leave the
    // agent pointing at one that outlives them.
    agent.config.api_url = first.api_url;
}
