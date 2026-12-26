//! Relintio agent protocol v2 — passport and request signing.
//!
//! Implements the platform's agent protocol contract and is verified against
//! the platform's passport conformance vectors by the shared conformance suite.
//!
//! Nothing here touches the network: the edge must keep deciding when the
//! control plane is unreachable, so a passport is verifiable with the licence
//! key alone.

const std = @import("std");

const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const base64url = std.base64.url_safe_no_pad;

/// Cookie an agent sets once a visitor has passed the challenge.
pub const cookie_name = "relintio_passport";

/// Absorbs clock drift between the challenge server and this agent.
pub const clock_skew_seconds: i64 = 60;

const min_ttl: i64 = 300;
const max_ttl: i64 = 604800;

/// Decoded body of a v2 token. Unknown fields are ignored rather than rejected —
/// that is the extension point for a future revision.
pub const Payload = struct {
    v: i64 = 0,
    exp: i64 = 0,
    b: [16]u8 = [_]u8{0} ** 16,
    ttl: ?i64 = null,
};

fn hexLower(out: []u8, bytes: []const u8) void {
    const digits = "0123456789abcdef";
    for (bytes, 0..) |byte, i| {
        out[i * 2] = digits[byte >> 4];
        out[i * 2 + 1] = digits[byte & 0x0F];
    }
}

/// The client identity a passport is tied to.
///
/// `user_agent` and `accept_language` must be the raw header values as
/// received. Trimming or lowercasing them here makes this agent disagree with
/// the challenge server, which locks every visitor out.
pub fn binding(
    license_key: []const u8,
    user_agent: []const u8,
    accept_language: []const u8,
) [16]u8 {
    var hasher = Sha256.init(.{});
    hasher.update(license_key);
    hasher.update("|");
    hasher.update(user_agent);
    hasher.update("|");
    hasher.update(accept_language);

    var digest: [Sha256.digest_length]u8 = undefined;
    hasher.final(&digest);

    var hex: [Sha256.digest_length * 2]u8 = undefined;
    hexLower(&hex, &digest);

    var out: [16]u8 = undefined;
    @memcpy(&out, hex[0..16]);

    return out;
}

/// Byte comparison that does not return early.
fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;

    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;

    return diff == 0;
}

/// Reads one integer field out of the flat, machine-generated payload.
fn readInt(json: []const u8, field: []const u8, buf: []u8) ?i64 {
    const needle = std.fmt.bufPrint(buf, "\"{s}\":", .{field}) catch return null;
    const at = std.mem.indexOf(u8, json, needle) orelse return null;

    var i = at + needle.len;
    const start = i;
    while (i < json.len and (std.ascii.isDigit(json[i]) or json[i] == '-')) : (i += 1) {}
    if (i == start) return null;

    return std.fmt.parseInt(i64, json[start..i], 10) catch null;
}

/// Reads one string field out of the flat, machine-generated payload.
fn readStr(json: []const u8, field: []const u8, buf: []u8) ?[]const u8 {
    const needle = std.fmt.bufPrint(buf, "\"{s}\":\"", .{field}) catch return null;
    const at = std.mem.indexOf(u8, json, needle) orelse return null;

    const start = at + needle.len;
    const rel = std.mem.indexOfScalar(u8, json[start..], '"') orelse return null;

    return json[start .. start + rel];
}

/// Verify a v2 pass token or passport cookie.
///
/// Pass `now` as 0 to use the wall clock. Returns null when the value is
/// malformed, forged, expired, or bound to a different client.
pub fn verify(
    value: []const u8,
    license_key: []const u8,
    user_agent: []const u8,
    accept_language: []const u8,
    now: i64,
) ?Payload {
    if (!std.mem.startsWith(u8, value, "v2.")) return null;

    var it = std.mem.splitScalar(u8, value, '.');
    _ = it.next() orelse return null;
    const body_b64 = it.next() orelse return null;
    const sig_b64 = it.next() orelse return null;
    if (it.next() != null) return null;

    var raw: [512]u8 = undefined;
    const raw_len = base64url.Decoder.calcSizeForSlice(body_b64) catch return null;
    if (raw_len == 0 or raw_len > raw.len) return null;
    base64url.Decoder.decode(raw[0..raw_len], body_b64) catch return null;

    var sig: [64]u8 = undefined;
    const sig_len = base64url.Decoder.calcSizeForSlice(sig_b64) catch return null;
    if (sig_len != HmacSha256.mac_length) return null;
    base64url.Decoder.decode(sig[0..sig_len], sig_b64) catch return null;

    var expected: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&expected, raw[0..raw_len], license_key);
    if (!constantTimeEql(&expected, sig[0..sig_len])) return null;

    const json = raw[0..raw_len];
    var scratch: [32]u8 = undefined;

    const exp = readInt(json, "exp", &scratch) orelse return null;
    const moment = if (now == 0) std.time.timestamp() else now;
    if (exp + clock_skew_seconds < moment) return null;

    const bound = readStr(json, "b", &scratch) orelse return null;
    const mine = binding(license_key, user_agent, accept_language);
    if (!constantTimeEql(bound, &mine)) return null;

    return Payload{
        .v = readInt(json, "v", &scratch) orelse 0,
        .exp = exp,
        .b = mine,
        .ttl = readInt(json, "ttl", &scratch),
    };
}

/// The cookie value this agent sets after a successful exchange.
///
/// Writes into `out` and returns the used slice. Pass `now` as 0 to use the
/// wall clock.
pub fn mint(
    out: []u8,
    ttl: i64,
    license_key: []const u8,
    user_agent: []const u8,
    accept_language: []const u8,
    now: i64,
) ![]const u8 {
    const moment = if (now == 0) std.time.timestamp() else now;
    const bound = binding(license_key, user_agent, accept_language);

    // Hand-built so field order and separators are fixed: the signature covers
    // these exact bytes.
    var raw_buf: [256]u8 = undefined;
    const raw = try std.fmt.bufPrint(
        &raw_buf,
        "{{\"v\":2,\"exp\":{d},\"b\":\"{s}\"}}",
        .{ moment + ttl, bound },
    );

    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, raw, license_key);

    var body_b64: [512]u8 = undefined;
    const body = base64url.Encoder.encode(&body_b64, raw);

    var sig_b64: [128]u8 = undefined;
    const sig = base64url.Encoder.encode(&sig_b64, &mac);

    return std.fmt.bufPrint(out, "v2.{s}.{s}", .{ body, sig });
}

/// Keep a signed-but-implausible ttl inside sane bounds.
pub fn clampTtl(ttl: i64) i64 {
    const value = if (ttl <= 0) 86400 else ttl;

    return @min(@max(value, min_ttl), max_ttl);
}

/// Signature for one ingest call.
///
/// `body` must be the exact bytes that will be transmitted; hashing a struct
/// and letting an HTTP client re-encode it yields a signature the server cannot
/// reproduce. Writes 64 hex characters into `out`.
pub fn signRequest(
    out: *[64]u8,
    body: []const u8,
    license_key: []const u8,
    timestamp: i64,
    nonce: []const u8,
) !void {
    var body_digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(body, &body_digest, .{});

    var body_hex: [Sha256.digest_length * 2]u8 = undefined;
    hexLower(&body_hex, &body_digest);

    var basis_buf: [256]u8 = undefined;
    const basis = try std.fmt.bufPrint(
        &basis_buf,
        "v1:{d}:{s}:{s}",
        .{ timestamp, nonce, body_hex },
    );

    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, basis, license_key);

    hexLower(out, &mac);
}

/// A nonce the server will accept: 18 random bytes, base64url-encoded to 24
/// characters. The server matches `[A-Za-z0-9_-]{16,128}` before it looks at the
/// signature at all, so standard base64 would be rejected on its padding and
/// raw bytes on almost anything.
const nonce_bytes = 18;
const nonce_chars = base64url.Encoder.calcSize(nonce_bytes);

/// The three headers that authenticate one ingest call.
///
/// The values sit inline rather than behind an allocator so that signing cannot
/// fail for want of memory on the telemetry path, where there is nobody to
/// report the failure to. The accessors hand back slices into the struct, so
/// keep it in a variable for as long as the request is in flight; reading them
/// off a temporary leaves them pointing at a dead stack slot.
pub const Headers = struct {
    /// Twenty characters is exactly the widest an i64 can print, sign included.
    timestamp_buf: [20]u8 = undefined,
    timestamp_len: usize = 0,
    nonce_buf: [nonce_chars]u8 = undefined,
    /// "v1=" and the 64 hex characters that follow it.
    signature_buf: [3 + 64]u8 = undefined,

    pub fn timestamp(self: *const Headers) []const u8 {
        return self.timestamp_buf[0..self.timestamp_len];
    }

    pub fn nonce(self: *const Headers) []const u8 {
        return &self.nonce_buf;
    }

    pub fn signature(self: *const Headers) []const u8 {
        return &self.signature_buf;
    }
};

/// Ready-made headers for an ingest call, with a fresh nonce per request.
///
/// The nonce is never reused because the server burns it: a second call
/// presenting the same one is rejected as a replay, so deriving it from
/// anything stable would break the request after this one. Pass `now` as 0 to
/// use the wall clock.
///
/// `body` must be the exact bytes that will be transmitted, for the reason
/// spelled out on `signRequest`.
pub fn signingHeaders(body: []const u8, license_key: []const u8, now: i64) !Headers {
    var out = Headers{};

    const moment = if (now == 0) std.time.timestamp() else now;
    const stamp = try std.fmt.bufPrint(&out.timestamp_buf, "{d}", .{moment});
    out.timestamp_len = stamp.len;

    var entropy: [nonce_bytes]u8 = undefined;
    std.crypto.random.bytes(&entropy);
    _ = base64url.Encoder.encode(&out.nonce_buf, &entropy);

    @memcpy(out.signature_buf[0..3], "v1=");
    try signRequest(out.signature_buf[3..], body, license_key, moment, &out.nonce_buf);

    return out;
}

// ── conformance ──────────────────────────────────────────────────────────────
// The vectors are shared by all twelve SDKs. A failure here means this agent
// disagrees with the challenge server, which in production means visitors who
// passed the challenge get blocked.

const testing = std.testing;

const test_key = "UP_LIVE_conformance0123456789abcdef";
const test_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const test_lang = "de-DE,de;q=0.9,en;q=0.8";
const test_now: i64 = 1785000000;

// Expected values copied from the platform's passport conformance vectors. Zig has no
// JSON-at-comptime story worth the dependency here, so they are inlined —
// contracts/README documents that they must be regenerated with the vectors.
const vec_binding = "7cbda5f0d333ab65";
const vec_binding_empty = "a1287e9766871eb3";
const vec_mint_86400 = "v2.eyJ2IjoyLCJleHAiOjE3ODUwODY0MDAsImIiOiI3Y2JkYTVmMGQzMzNhYjY1In0.OrHR6m5yO-sytux7BoaGDjZ_LOCSYMUAI_v1UOO-FLU";
const vec_valid_token = "v2.eyJ2IjoyLCJleHAiOjE3ODUwMDAwOTAsInR0bCI6ODY0MDAsImp0aSI6IkZJWEVESlRJMDAwMDAwMDEiLCJiIjoiN2NiZGE1ZjBkMzMzYWI2NSJ9.E4MzKDKg0tZlNz_nCK9CmPOiDhqbjrwv2qu-uPnFV-E";
const vec_signature = "328849c6022eaf388d6a349eaf8ca8842e88a9ab75cbb8d26a8b19bdcd0bfde7";

test "binding matches the shared vectors" {
    try testing.expectEqualStrings(vec_binding, &binding(test_key, test_ua, test_lang));
    try testing.expectEqualStrings(vec_binding_empty, &binding(test_key, "", ""));
}

test "mint matches the shared vector" {
    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(
        vec_mint_86400,
        try mint(&buf, 86400, test_key, test_ua, test_lang, test_now),
    );
}

test "the shared pass-token vector verifies and carries its ttl" {
    const payload = verify(vec_valid_token, test_key, test_ua, test_lang, test_now);
    try testing.expect(payload != null);
    try testing.expectEqual(@as(?i64, 86400), payload.?.ttl);
}

test "a freshly minted passport verifies, but only for the client it was bound to" {
    var buf: [512]u8 = undefined;
    const minted = try mint(&buf, 3600, test_key, test_ua, test_lang, test_now);

    try testing.expect(std.mem.startsWith(u8, minted, "v2."));
    try testing.expect(verify(minted, test_key, test_ua, test_lang, test_now) != null);
    try testing.expect(verify(minted, test_key, "curl/8.4.0", test_lang, test_now) == null);
    try testing.expect(verify(minted, "UP_LIVE_other", test_ua, test_lang, test_now) == null);
}

test "an expired passport is rejected once past the skew window" {
    var buf: [512]u8 = undefined;
    const minted = try mint(&buf, 3600, test_key, test_ua, test_lang, test_now);

    // Inside the 60s allowance.
    try testing.expect(verify(minted, test_key, test_ua, test_lang, test_now + 3600 + 30) != null);
    // Beyond it.
    try testing.expect(verify(minted, test_key, test_ua, test_lang, test_now + 3600 + 120) == null);
}

test "malformed values are rejected" {
    try testing.expect(verify("", test_key, test_ua, test_lang, test_now) == null);
    try testing.expect(verify("v2.abc", test_key, test_ua, test_lang, test_now) == null);
    try testing.expect(verify("v2.!!!.!!!", test_key, test_ua, test_lang, test_now) == null);
    try testing.expect(verify("v3.a.b", test_key, test_ua, test_lang, test_now) == null);
}

test "ttl is clamped" {
    try testing.expectEqual(@as(i64, 300), clampTtl(10));
    try testing.expectEqual(@as(i64, 604800), clampTtl(99999999));
    try testing.expectEqual(@as(i64, 86400), clampTtl(86400));
    try testing.expectEqual(@as(i64, 86400), clampTtl(0));
}

test "request signature matches the shared vector" {
    var out: [64]u8 = undefined;
    try signRequest(
        &out,
        "{\"license_key\":\"UP_LIVE_conformance0123456789abcdef\",\"ip\":\"203.0.113.47\",\"action\":\"BLOCK\"}",
        test_key,
        test_now,
        "NONCE00000000001",
    );

    try testing.expectEqualStrings(vec_signature, &out);
}

test "signing headers agree with signRequest and are shaped as the server demands" {
    const body = "{\"a\":1}";

    var headers = try signingHeaders(body, test_key, test_now);

    try testing.expectEqualStrings("1785000000", headers.timestamp());

    // The server checks the nonce's length and charset before it checks the
    // signature, so a nonce it will not look at makes the signature moot.
    try testing.expect(headers.nonce().len >= 16 and headers.nonce().len <= 128);
    for (headers.nonce()) |c| {
        try testing.expect(std.ascii.isAlphanumeric(c) or c == '-' or c == '_');
    }

    try testing.expect(std.mem.startsWith(u8, headers.signature(), "v1="));

    var expected: [64]u8 = undefined;
    try signRequest(&expected, body, test_key, test_now, headers.nonce());
    try testing.expectEqualStrings(&expected, headers.signature()[3..]);
}

test "each call gets its own nonce" {
    const first = try signingHeaders("{}", test_key, test_now);
    const second = try signingHeaders("{}", test_key, test_now);

    try testing.expect(!std.mem.eql(u8, &first.nonce_buf, &second.nonce_buf));
}
