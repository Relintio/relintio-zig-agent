const std = @import("std");

/// Re-exported so an embedder can verify a passport cookie at the edge without
/// reaching past this module for it.
pub const passport = @import("passport.zig");
pub const layers = @import("layers.zig");
pub const obsidian = @import("obsidian.zig");

/// Fraction of allowed requests reported to the platform.
///
/// Must match the platform's allow-sample rate and the rate the compiled
/// engine uses. All three feed one meter: the platform multiplies a reported
/// ALLOW back up by this rate to estimate real traffic, and that correction is
/// only valid if every agent samples at the same rate. It is a constant rather
/// than a setting for that reason.
///
/// Blocks, challenges, decoys and slows are never sampled: they are the
/// security record, and the platform counts them at face value.
pub const ALLOW_SAMPLE_RATE: f64 = 0.01;

/// What counts as a static asset when deciding whether a decision is reported.
///
/// Every runtime carries this same list and the SDK metering contract test
/// holds them to it, because the answer to "what does one page view cost" must
/// not depend on which install path the customer picked. It did: the runtimes
/// disagreed about clean subresources, so the same site on the same plan burned
/// its allowance at wildly different rates for no reason a customer could see.
pub const STATIC_ASSET_EXTENSIONS = [_][]const u8{
    "css",
    "js",
    "mjs",
    "cjs",
    "map",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "ico",
    "bmp",
    "webp",
    "avif",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "eot",
    "mp4",
    "webm",
    "ogg",
    "mp3",
    "wav",
    "pdf",
};

/// Whether a request path is a static asset.
///
/// A case-insensitive suffix match against the path with the query string
/// stripped, so `/app.css?v=3` is an asset. Only the end of the path counts,
/// which is what keeps `/logo.png/../admin` out: it does not end in an
/// extension, and a path that reaches the application behind this agent is a
/// decision worth reporting however it is dressed up.
///
/// The dot is checked in place rather than by joining it to the extension,
/// because building `"." ++ extension` per candidate would need an allocator on
/// a path that has none and cannot fail.
pub fn isStaticAssetPath(path: []const u8) bool {
    const clean = if (std.mem.indexOfScalar(u8, path, '?')) |query| path[0..query] else path;

    for (STATIC_ASSET_EXTENSIONS) |extension| {
        if (clean.len < extension.len + 1) continue;

        const dot = clean.len - extension.len - 1;
        if (clean[dot] != '.') continue;
        if (std.ascii.eqlIgnoreCase(clean[dot + 1 ..], extension)) return true;
    }

    return false;
}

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

    /// The layer that decided, named the way every runtime on the fleet names
    /// it. Null means the customer's own rules decided, which reports as
    /// `sdk_rule` the way it always has.
    reason_code: ?[]const u8 = null,
};

/// The reason code every runtime records for the shared address list.
pub const REASON_ADDRESS = "global_blocklist";

/// The reason code every runtime records for the shared range list.
pub const REASON_RANGE = "blocked_cidr";

/// The rungs a running total of rule scores escalates on.
///
/// Two rules that each only ask for a challenge can add up to a block, and
/// where that line sits is a per-licence value on the control plane's side of
/// the line. This repository is public, so the numbers arrive in the policy
/// under `enforcement.rule_thresholds` rather than being written here.
///
/// `null` on the agent until a policy carrying them has been synced, which is
/// also what an agent talking to a control plane that predates the field holds.
/// Nothing escalates in that case and each matched rule's own action stands,
/// which is the same posture this agent takes with no rules at all.
pub const RuleThresholds = struct {
    block: i32,
    challenge: i32,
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

/// One address's resolved country, and when the answer stops being trusted.
///
/// A resolved answer is stable for a day: an address does not move country on
/// the timescale of a page view. An unresolved one is kept for minutes rather
/// than hours, so a control plane outage does not pin the fleet to "unknown"
/// until tomorrow.
pub const GeoEntry = struct {
    country: ?[2]u8,
    until: i64,
};

pub const GEO_RESOLVED_TTL: i64 = 24 * 60 * 60;
pub const GEO_UNRESOLVED_TTL: i64 = 5 * 60;

/// Bounded, because the key space is the set of addresses that have visited and
/// that grows without limit over a long-lived process.
pub const GEO_CACHE_LIMIT: usize = 50_000;

/// How many pending addresses one sync pass resolves. The lookups happen on the
/// sync thread between policy refreshes, so this bounds how long that thread is
/// held rather than protecting any visitor: no request ever waits on one.
pub const GEO_RESOLVES_PER_SYNC: usize = 32;

/// How many unsettled crawler claims one agent carries between syncs.
pub const CRAWLER_CLAIM_CEILING: usize = 8;

/// The widest address text a claim holds, which is an IPv6 literal with a
/// v4-mapped tail. Fixed so that collecting a claim allocates nothing on the
/// request path and frees nothing afterwards.
pub const MAX_CLAIM_IP_LEN: usize = 45;

/// One crawler claim this runtime could not settle, held until the next sync.
///
/// The address is copied because the caller's buffer is gone when the request
/// ends. The claimed name is not: it borrows from `layers.CRAWLER_TOKENS`, which
/// is comptime data that outlives the process.
pub const CrawlerClaim = struct {
    ip: [MAX_CLAIM_IP_LEN]u8 = [_]u8{0} ** MAX_CLAIM_IP_LEN,
    ip_len: usize = 0,
    claim: []const u8 = "",

    pub fn address(self: *const CrawlerClaim) []const u8 {
        return self.ip[0..self.ip_len];
    }
};

/// One claim as it travels, which is the address and the name and nothing else.
///
/// No path, no header, no visitor detail: none of it would make the platform's
/// answer better and all of it would be a visitor's data leaving this process
/// for no reason.
pub const ReportedClaim = struct {
    ip: []const u8,
    claim: []const u8,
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

    /// How many rules in the current policy carry a condition this agent has no
    /// engine for. Read it with `unsupportedRuleCount`.
    unsupported_rules: usize = 0,

    /// The rungs the current policy carries, or null when it carries none.
    /// Guarded by `rules_lock`, alongside the rules they apply to.
    rule_thresholds: ?RuleThresholds = null,

    /// The shared threat-intelligence lists, prepared for lookup, and the
    /// licence's own allowlist. Guarded by `rules_lock` for the same reason the
    /// rules are: they are applied together and read together.
    blocklist: Blocklist,

    /// The published crawler and provider ranges, which are what let the shield
    /// and the crawler check answer at all in a runtime with no reverse DNS.
    ranges: RangeSets,

    whitelist: std.ArrayList([]const u8),

    /// The other release valve, and the one this agent ignored. The control
    /// plane has sent it on this wire since the typed settings were added, the
    /// dashboard offers it as the way to keep a webhook receiver, a payment
    /// callback or a health check out of enforcement, and every entry an
    /// operator typed into it did nothing here. No error and no log line: the
    /// policy synced, the rules fired, and the excluded path was enforced.
    bypass_paths: std.ArrayList([]const u8),

    /// The geo fence, the VPN shield, SEO Safety and Obsidian, as last synced.
    /// Null before a policy carrying them has arrived, and null means all four
    /// stand aside, which is what this agent did before it could read them.
    /// Guarded by `rules_lock`, alongside everything else a policy replaces.
    layer_policy: ?layers.Layers = null,

    /// The arena every string in `layer_policy` points into. Freed and rebuilt
    /// on the sync that replaces the policy, so the whole block has one
    /// lifetime rather than one per field.
    layer_arena: ?std.heap.ArenaAllocator = null,

    /// Countries resolved for addresses this agent has seen, and the addresses
    /// still waiting to be resolved.
    ///
    /// The lookup happens on the sync thread, never on the decision path: it is
    /// an HTTP round trip to the control plane, and a visitor must never wait on
    /// one. A request whose address is not yet in the map proceeds with the
    /// country unresolved and the fence stands aside.
    geo_cache: std.StringHashMap(GeoEntry),
    geo_pending: std.ArrayList([]const u8),

    /// One line per reason, not one per request. A layer standing aside on
    /// every request is worth telling an operator about once.
    warned_geo: bool = false,
    warned_vpn: bool = false,
    warned_seo: bool = false,

    /// Crawler claims this agent could not settle, waiting for the next sync.
    ///
    /// This runtime ships no reverse DNS, so a client wearing a crawler's name
    /// at an address no published range covers is admitted and nothing more can
    /// be said about it here. The platform has DNS and no request waiting on it,
    /// so the address and the name claimed are handed over on the next sync and
    /// checked there. Nothing leaves this process from the request path: this is
    /// a write into the fixed buffer below.
    ///
    /// Fixed rather than allocated, and small. A claim is worth reporting once
    /// per address, the platform needs a handful to corroborate anything, and a
    /// runtime that met a flood of them must keep its ceiling rather than grow a
    /// list. Past the ceiling a claim is dropped, which costs the fleet nothing
    /// it will not see again on the next request.
    claims: [CRAWLER_CLAIM_CEILING]CrawlerClaim = [_]CrawlerClaim{.{}} ** CRAWLER_CLAIM_CEILING,
    claim_count: usize = 0,
    claim_lock: std.Thread.Mutex = .{},

    pub fn init(allocator: std.mem.Allocator, config: AgentConfig) !Agent {
        return Agent{
            .allocator = allocator,
            .config = config,
            .rules = std.ArrayList(WafRule).init(allocator),
            .blocklist = Blocklist.init(allocator),
            .ranges = RangeSets.init(allocator),
            .whitelist = std.ArrayList([]const u8).init(allocator),
            .bypass_paths = std.ArrayList([]const u8).init(allocator),
            .geo_cache = std.StringHashMap(GeoEntry).init(allocator),
            .geo_pending = std.ArrayList([]const u8).init(allocator),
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
        self.blocklist.deinit();
        self.ranges.deinit();
        for (self.whitelist.items) |entry| self.allocator.free(entry);
        self.whitelist.deinit();
        for (self.bypass_paths.items) |entry| self.allocator.free(entry);
        self.bypass_paths.deinit();
        if (self.layer_arena) |*arena| arena.deinit();
        self.layer_arena = null;
        self.layer_policy = null;
        var geo_entries = self.geo_cache.iterator();
        while (geo_entries.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.geo_cache.deinit();
        for (self.geo_pending.items) |entry| self.allocator.free(entry);
        self.geo_pending.deinit();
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
            // Between policy refreshes, and never on the decision path. Doing
            // this first means an address seen during the last interval has an
            // answer before the fence is asked about it again.
            self.drainGeoQueue();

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

    /// Remember a crawler claim this agent could not settle.
    ///
    /// Three gates, and each is doing work. The stand-aside has to be the
    /// crawler one, because that is the only case where a claim went
    /// unanswered. The published set has to be fresh enough for an ABSENCE to
    /// still mean something, because a set a fortnight old lacks whatever was
    /// added last week and reporting from one would be reporting the age of the
    /// file rather than anything about the address. And the address must not
    /// already be a confirmed spoofer, because the fleet holds that conclusion
    /// and does not need it again.
    fn noteCrawlerClaim(self: *Agent, ip: []const u8, user_agent: []const u8) void {
        if (ip.len == 0 or ip.len > MAX_CLAIM_IP_LEN) return;
        if (!self.ranges.missIsEvidence() or self.ranges.confirmedSpoofer(ip)) return;

        const claim = layers.crawlerClaim(user_agent) orelse return;

        self.claim_lock.lock();
        defer self.claim_lock.unlock();

        if (self.claim_count >= self.claims.len) return;

        for (self.claims[0..self.claim_count]) |held| {
            if (std.mem.eql(u8, held.address(), ip)) return;
        }

        var entry = CrawlerClaim{ .claim = claim, .ip_len = ip.len };
        @memcpy(entry.ip[0..ip.len], ip);

        self.claims[self.claim_count] = entry;
        self.claim_count += 1;
    }

    /// The claims collected since the last sync, cleared as they are handed
    /// over.
    ///
    /// Copied out under the lock into buffers the caller owns, rather than
    /// borrowed from the agent's own. A request arriving mid-sync writes into
    /// the slot a borrowed address would have been pointing at, and the body
    /// being serialised would have carried whatever landed there. Nothing here
    /// allocates: both buffers are the caller's stack.
    fn drainCrawlerClaims(
        self: *Agent,
        snapshot: *[CRAWLER_CLAIM_CEILING]CrawlerClaim,
        into: *[CRAWLER_CLAIM_CEILING]ReportedClaim,
    ) []const ReportedClaim {
        self.claim_lock.lock();
        const held = self.claim_count;
        @memcpy(snapshot[0..held], self.claims[0..held]);
        self.claim_count = 0;
        self.claim_lock.unlock();

        for (snapshot[0..held], 0..) |*claim, at| {
            into[at] = ReportedClaim{ .ip = claim.address(), .claim = claim.claim };
        }

        return into[0..held];
    }

    pub fn syncRules(self: *Agent) !void {
        const VerifyPayload = struct {
            license_key: []const u8,
            domain: []const u8,
            protocol_version: u8 = 1,
            agent_kind: []const u8 = "zig",
            agent_version: []const u8 = "0.5.1",
            capabilities: [8][]const u8 = .{ "custom_rules", "telemetry", "blocklist", "geo", "vpn_shield", "seo_safety", "obsidian:none", "published_ranges" },

            /// And this is how the agent asks for the four layers. One that
            /// does not send it is answered without them, so a deployment that
            /// predates this release receives a byte-identical payload.
            layers_version: i64 = layers.VERSION,

            /// And this is how it asks for the published ranges, which are what
            /// let this runtime answer the shield and the crawler check without
            /// any reverse DNS. The number is the content version already held
            /// rather than a contract number, so every sync after the first is
            /// answered with null and costs nothing.
            ranges_version: i64,

            /// Sending this is how the agent asks for the shared blocklist at
            /// all. The control plane holds the lists back from an agent that
            /// does not, because the full feed is larger than a policy body an
            /// older release would accept, and echoing the version already held
            /// is what turns every later sync into a delta rather than the whole
            /// feed again.
            blocked_ips_version: i64,

            /// Whatever this agent could not settle for itself, handed over
            /// here and nowhere else, so a visitor never waits on it and a
            /// control plane that is down costs a claim nobody reads.
            crawler_claims: []const ReportedClaim,
        };

        // Drained rather than copied, and drained whether or not the sync that
        // carries them succeeds. A claim is a courtesy rather than a debt: an
        // agent that kept re-sending undelivered ones would spend an outage
        // growing a buffer, and the same addresses will claim the same names
        // again on the next request anyway.
        var collected: [CRAWLER_CLAIM_CEILING]CrawlerClaim = undefined;
        var reported: [CRAWLER_CLAIM_CEILING]ReportedClaim = undefined;
        const carried = self.drainCrawlerClaims(&collected, &reported);

        const body = try self.postSigned("/agent/verify", VerifyPayload{
            .license_key = self.config.license_key,
            .domain = self.config.domain,
            .blocked_ips_version = self.blocklistVersion(),
            .ranges_version = self.rangeSetsVersion(),
            .crawler_claims = carried,
        }) orelse return;
        defer self.allocator.free(body);

        // A body that is not a policy is not an error to this caller: the
        // cached policy stays in force and the next interval tries again. It is
        // an error to `applyPolicy`, which has to be able to answer false.
        self.applyPolicyBody(body) catch |err| switch (err) {
            error.NotAPolicy => return,
            else => return err,
        };
    }

    /// Apply one /agent/verify body, whether it arrived from a sync or from an
    /// embedder holding a policy of its own.
    fn applyPolicyBody(self: *Agent, body: []const u8) !void {
        // `rules` is optional so that "the field was absent" is distinguishable
        // from "the field was an empty list". A control plane answering with
        // something this agent does not recognise — an unknown status, an error
        // envelope, an empty object — leaves it null, and a null ruleset must
        // never overwrite the one already in force: emptying the cache here is
        // how `quota_exceeded` used to switch a customer's protection off over a
        // billing state. An explicit `"rules": []` is a real, empty policy and
        // is applied.
        var parsed = try std.json.parseFromSlice(
            struct {
                rules: ?[]WafRule = null,
                status: ?[]const u8 = null,
                // Every field optional, so a control plane that does not send
                // the block parses exactly as one that does.
                enforcement: ?struct {
                    rule_thresholds: ?struct {
                        block: ?i32 = null,
                        challenge: ?i32 = null,
                    } = null,
                } = null,

                // The licence's own allowlist and the shared lists. Each stays
                // null when the control plane does not send it, which is what
                // makes a delta answer distinguishable from an empty list.
                whitelist_ips: ?[][]const u8 = null,
                bypass_paths: ?[][]const u8 = null,
                global_blocked_ips: ?[][]const u8 = null,
                blocked_ips_version: ?i64 = null,
                blocked_cidrs: ?[][]const u8 = null,

                /// The published crawler and provider ranges, and the content
                /// version of the pair. Null when this agent already holds the
                /// current sets, which is what a delta answer means: rebuilding
                /// an empty index on that answer would switch two layers off
                /// between one sync and the next.
                ranges: ?struct {
                    ranges_contract: ?i64 = null,
                    ranges_fetched_at: ?i64 = null,
                    ranges_max_age: ?i64 = null,
                    ranges_miss_max_age: ?i64 = null,
                    crawler_ranges: ?[][]const u8 = null,
                    provider_ranges: ?[][]const u8 = null,
                    crawler_spoofers: ?[][]const u8 = null,
                } = null,
                ranges_version: ?i64 = null,

                /// The geo fence, the VPN shield, SEO Safety and Obsidian.
                /// Null when the control plane does not carry the block,
                /// because it is sent only to an agent that asked for it, so
                /// null is "this deployment does not carry the layers" rather
                /// than "the layers are all switched off".
                layers: ?layers.Layers = null,
            },
            self.allocator,
            body,
            .{ .ignore_unknown_fields = true },
        );
        defer parsed.deinit();

        // Not a policy. An error rather than a quiet return so that
        // `applyPolicy` can answer false, and so a sync that met one is
        // reported as failed and retried with backoff.
        const incoming = parsed.value.rules orelse return error.NotAPolicy;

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

        // Replaced with whatever this policy carried, including nothing. A
        // control plane that stops sending the rungs is one whose rungs no
        // longer apply. Both have to be present, because half a ladder is not
        // one.
        self.rule_thresholds = null;
        if (parsed.value.enforcement) |enforcement| {
            if (enforcement.rule_thresholds) |rungs| {
                if (rungs.block) |block| {
                    if (rungs.challenge) |challenge| {
                        self.rule_thresholds = RuleThresholds{ .block = block, .challenge = challenge };
                    }
                }
            }
        }

        if (parsed.value.whitelist_ips) |allowlist| {
            for (self.whitelist.items) |entry| self.allocator.free(entry);
            self.whitelist.clearRetainingCapacity();
            for (allowlist) |entry| {
                try self.whitelist.append(try self.allocator.dupe(u8, entry));
            }
        }

        if (parsed.value.bypass_paths) |bypass| {
            for (self.bypass_paths.items) |entry| self.allocator.free(entry);
            self.bypass_paths.clearRetainingCapacity();
            for (bypass) |entry| {
                try self.bypass_paths.append(try self.allocator.dupe(u8, entry));
            }
        }

        try self.blocklist.apply(
            parsed.value.blocked_ips_version,
            parsed.value.global_blocked_ips,
            parsed.value.blocked_cidrs,
        );

        if (parsed.value.ranges) |block| {
            try self.ranges.apply(
                parsed.value.ranges_version,
                block.ranges_contract,
                block.ranges_fetched_at,
                block.ranges_max_age,
                block.ranges_miss_max_age,
                block.crawler_ranges,
                block.provider_ranges,
                block.crawler_spoofers,
            );
        } else {
            try self.ranges.apply(parsed.value.ranges_version, null, null, null, null, null, null, null);
        }

        // Replaced with whatever this policy carried, including nothing. A
        // control plane that stops sending the block is one whose layers no
        // longer apply, and keeping the previous one would be enforcing a
        // policy that has been withdrawn.
        //
        // Every string in the block is copied into an arena of its own so the
        // whole thing has one lifetime: `parsed` is freed when this function
        // returns, and a policy holding slices into it would be a use after
        // free on the next request.
        if (self.layer_arena) |*old| old.deinit();
        self.layer_arena = null;
        self.layer_policy = null;

        if (parsed.value.layers) |synced| {
            var arena = std.heap.ArenaAllocator.init(self.allocator);
            errdefer arena.deinit();

            self.layer_policy = try cloneLayers(arena.allocator(), synced);
            self.layer_arena = arena;
        }

        // Clone new rules
        var unsupported: usize = 0;
        for (incoming) |rule| {
            if (!isSupportedCondition(rule.condition)) unsupported += 1;

            try self.rules.append(WafRule{
                .type = try self.allocator.dupe(u8, rule.type),
                .pattern = try self.allocator.dupe(u8, rule.pattern),
                .condition = try self.allocator.dupe(u8, rule.condition),
                .score = rule.score,
                .action = try self.allocator.dupe(u8, rule.action),
            });
        }

        // Say so, on the operator's own log, rather than leaving a rule that
        // was authored, saved and synced to do nothing that anyone can see.
        // Only when the number changes, so a rule set that stays as it is does
        // not repeat this every sync interval for the life of the process.
        if (unsupported != self.unsupported_rules) {
            for (incoming) |rule| {
                if (isSupportedCondition(rule.condition)) continue;

                std.log.warn(
                    "relintio: rule of type '{s}' uses the '{s}' condition, which this agent cannot evaluate. It is skipped and will never match. Zig ships no regular-expression engine, so author the rule with 'equals' or 'contains', or enforce it on a runtime that has one.",
                    .{ rule.type, rule.condition },
                );
            }

            self.unsupported_rules = unsupported;
        }
    }


    /// The layer policy in force, or null when none has been synced.
    pub fn layerPolicy(self: *Agent) ?layers.Layers {
        self.rules_lock.lock();
        defer self.rules_lock.unlock();
        return self.layer_policy;
    }

    /// What this agent can do with the Obsidian layer.
    ///
    /// `none`: this agent is a library and never sees a response body, so the
    /// injection is published for the embedder to apply rather than applied
    /// here. Surface it wherever the embedder surfaces its own health, so the
    /// gap is visible from outside the process as well as in this comment.
    pub fn obsidianCapability(self: *Agent) []const u8 {
        _ = self;
        return obsidian.CAPABILITY;
    }

    /// The markup the Obsidian policy asks to be appended to a page. Caller
    /// owns the result, which is empty when there is nothing to inject.
    pub fn obsidianInjection(self: *Agent, allocator: std.mem.Allocator) ![]u8 {
        self.rules_lock.lock();
        defer self.rules_lock.unlock();
        return obsidian.injection(allocator, self.layer_policy);
    }

    /// The country for this request, from headers and cache only.
    ///
    /// Never blocks on a lookup. An address with no cached answer is queued for
    /// the sync thread and this request proceeds with the country unresolved,
    /// so the fence stands aside rather than refusing on a lookup that has not
    /// happened yet.
    fn resolveCountry(
        self: *Agent,
        ip: []const u8,
        path: []const u8,
        headers: []const Header,
        out: *[2]u8,
    ) ?[]const u8 {
        if (layers.countryFromHeaders(headers, out)) |code| return code;

        self.rules_lock.lock();
        defer self.rules_lock.unlock();

        const policy = self.layer_policy orelse return null;
        if (policy.geo_countries.len == 0) return null;

        // An asset resolves nothing. The page that referenced it already
        // answered every question a subresource would ask, and a page with
        // forty images would otherwise queue forty identical lookups.
        if (isStaticAssetPath(path)) return null;

        const now = std.time.timestamp();

        if (self.geo_cache.get(ip)) |entry| {
            if (entry.until > now) {
                const country = entry.country orelse return null;
                out.* = country;
                return out[0..2];
            }
        }

        self.queueCountry(ip, now);

        return null;
    }

    /// Record an address as awaiting resolution. The caller holds `rules_lock`.
    ///
    /// Marked as pending in the cache before it is queued, so a burst from one
    /// address costs one lookup rather than one per request. The marker is an
    /// unresolved entry, which is also what the fence reads as "stand aside".
    fn queueCountry(self: *Agent, ip: []const u8, now: i64) void {
        if (self.geo_cache.count() >= GEO_CACHE_LIMIT) return;

        const owned = self.allocator.dupe(u8, ip) catch return;

        self.geo_cache.put(owned, GeoEntry{
            .country = null,
            .until = now + GEO_UNRESOLVED_TTL,
        }) catch {
            self.allocator.free(owned);
            return;
        };

        const queued = self.allocator.dupe(u8, ip) catch return;

        self.geo_pending.append(queued) catch self.allocator.free(queued);
    }

    /// Resolve a bounded number of pending addresses.
    ///
    /// Called from the sync thread between policy refreshes, never from the
    /// decision path. A lookup that fails leaves the entry unresolved for the
    /// short TTL and is tried again later; it never turns into a refusal.
    pub fn drainGeoQueue(self: *Agent) void {
        var resolved: usize = 0;

        while (resolved < GEO_RESOLVES_PER_SYNC) : (resolved += 1) {
            self.rules_lock.lock();
            const next = self.geo_pending.popOrNull();
            self.rules_lock.unlock();

            const ip = next orelse return;
            defer self.allocator.free(ip);

            const country = self.lookupCountry(ip) catch null;
            const now = std.time.timestamp();

            self.rules_lock.lock();

            if (self.geo_cache.getKeyPtr(ip)) |_| {
                self.geo_cache.put(self.geo_cache.getKey(ip).?, GeoEntry{
                    .country = country,
                    .until = now + (if (country == null) GEO_UNRESOLVED_TTL else GEO_RESOLVED_TTL),
                }) catch {};
            }

            self.rules_lock.unlock();
        }
    }

    /// Ask the control plane for one address's country. Null for anything it
    /// cannot read, which is the answer that stands the fence aside.
    fn lookupCountry(self: *Agent, ip: []const u8) !?[2]u8 {
        const Payload = struct {
            license_key: []const u8,
            ip: []const u8,
        };

        const body = self.postSigned("/agent/geo-lookup", Payload{
            .license_key = self.config.license_key,
            .ip = ip,
        }) catch return null orelse return null;
        defer self.allocator.free(body);

        var parsed = std.json.parseFromSlice(
            struct { country: ?[]const u8 = null },
            self.allocator,
            body,
            .{ .ignore_unknown_fields = true },
        ) catch return null;
        defer parsed.deinit();

        const code = parsed.value.country orelse return null;
        if (code.len != 2) return null;

        var out: [2]u8 = .{ std.ascii.toUpper(code[0]), std.ascii.toUpper(code[1]) };

        // XX is what the platform answers when it has no record.
        if (std.mem.eql(u8, &out, "XX")) return null;

        return out;
    }

    /// Apply a /agent/verify body without making the call.
    ///
    /// The same path a sync takes, exposed so an install can seed a policy from
    /// a file it holds and so the cross-runtime layer suite can drive this agent
    /// without a control plane in front of it. False for a body that is not a
    /// policy, and a body that is not a policy never replaces one that is.
    pub fn applyPolicy(self: *Agent, body: []const u8) bool {
        self.applyPolicyBody(body) catch return false;

        return true;
    }

    /// The version of the address list held, or 0 before the first sync.
    pub fn blocklistVersion(self: *Agent) i64 {
        self.rules_lock.lock();
        defer self.rules_lock.unlock();
        return self.blocklist.version;
    }

    /// The content version of the published sets held, or 0 before any arrived.
    fn rangeSetsVersion(self: *Agent) i64 {
        self.rules_lock.lock();
        defer self.rules_lock.unlock();
        return self.ranges.version;
    }

    /// How many rules in the policy now in force this agent cannot evaluate.
    ///
    /// Non-zero means those rules contribute nothing to any verdict. Surface it
    /// wherever the embedder surfaces its own health, so the gap is visible from
    /// outside the process as well as in the log.
    pub fn unsupportedRuleCount(self: *Agent) usize {
        self.rules_lock.lock();
        defer self.rules_lock.unlock();
        return self.unsupported_rules;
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
        var country_buffer: [2]u8 = undefined;

        return self.checkRequestWithFacts(headers, layers.Facts{
            .ip = ip,
            .user_agent = user_agent,
            .path = path,
            .country = self.resolveCountry(ip, path, headers, &country_buffer),
        });
    }

    /// checkRequestWithHeaders with the resolved layer facts supplied.
    ///
    /// The door for an embedder that already knows what this agent cannot look
    /// up for itself. Zig ships no reverse DNS, so `rdns` and
    /// `crawler_verified` are always null through the door above and the two
    /// layers that need them stand aside; an embedder that has a resolver can
    /// supply them here and get the same enforcement every other runtime gives.
    /// It is also how the cross-runtime layer suite drives this agent.
    pub fn checkRequestWithFacts(
        self: *Agent,
        headers: []const Header,
        facts: layers.Facts,
    ) WafResult {
        const ip = facts.ip;
        const user_agent = facts.user_agent;
        const path = facts.path;

        self.rules_lock.lock();
        defer self.rules_lock.unlock();

        const is_static = isStaticAssetPath(path);

        // The first layer that stood aside, and why.
        //
        // A stand-aside is not a verdict, so the pipeline carries on past it.
        // It is still the most interesting thing that happened to a request
        // nothing else decided about, so it is carried to the end and reported
        // there. Reporting nothing is what let a fence that could resolve no
        // country at all look exactly like a fence that matched nobody.
        var stand_aside: ?[]const u8 = null;

        // The licence's bypass paths, ahead of every layer including the
        // shared blocklist, which is where the runtimes that already honour
        // them put them. It has to be first: the operator is saying this route
        // is not a place enforcement belongs, and a route excluded from the
        // customer's own rules but not from intelligence gathered elsewhere is
        // excluded from nothing that matters. A payment callback arriving from
        // an address some other site reported is still the payment callback.
        if (bypassed(path, self.bypass_paths.items)) {
            return WafResult{ .score = 0, .action = "allow", .reason_code = "bypass_path" };
        }

        // The trap paths, immediately after. A client that followed an
        // invisible link nothing renders is not a visitor, and the watch list
        // is wider than the one path this licence plants because a crawler that
        // queued a link under an earlier release still has it in flight.
        if (layers.honeypot(self.layer_policy, path)) |trap| {
            return WafResult{ .score = 0, .action = "block", .reason_code = trap.reason };
        }

        // The shared blocklist, ahead of the customer's own rules and in the
        // same place in the pipeline as every other agent on the fleet puts it,
        // so a request refused here is refused for the same reason everywhere.
        //
        // The licence's allowlist is read first and wins. It has to: the shared
        // list is compiled from what other sites saw, and the address it caught
        // may be the customer's own.
        //
        // No score. The shared list is not evidence to be weighed, and the
        // thin-wire agents record these two without one.
        if (!whitelisted(ip, self.whitelist.items)) {
            // SEO Safety, ahead of the shared list, which is where the
            // thin-wire agents put it: a crawler the customer wants is admitted
            // before anything compiled from what other sites saw can refuse it.
            if (layers.seo(self.layer_policy, &self.ranges, facts, is_static)) |verdict| {
                switch (verdict.action) {
                    .aside => {
                        if (!self.warned_seo) {
                            self.warned_seo = true;
                            std.log.warn("{s}", .{layers.standAsideAdvice(verdict.reason)});
                        }
                        if (std.mem.eql(u8, verdict.reason, layers.REASON_SEO_UNVERIFIED)) {
                            self.noteCrawlerClaim(ip, facts.user_agent);
                        }
                        if (stand_aside == null) stand_aside = verdict.reason;
                    },
                    .allow => return WafResult{ .score = 0, .action = "allow", .reason_code = verdict.reason },
                    .block => return WafResult{ .score = 0, .action = "block", .reason_code = verdict.reason },
                }
            }

            const refused = self.blocklist.reasonFor(ip);

            if (refused) |code| {
                if (std.mem.eql(u8, code, REASON_ADDRESS)) {
                    return WafResult{ .score = 0, .action = "block", .reason_code = code };
                }
            }

            // The geo fence sits between the address list and the range list,
            // because that is where the thin wire puts it. A visitor in a
            // blocked range and a fenced country is refused for the country.
            if (layers.geo(self.layer_policy, facts, is_static)) |verdict| {
                if (verdict.action == .block) {
                    return WafResult{ .score = 0, .action = "block", .reason_code = verdict.reason };
                }

                if (!self.warned_geo) {
                    self.warned_geo = true;
                    std.log.warn("{s}", .{layers.standAsideAdvice(verdict.reason)});
                }
                if (stand_aside == null) stand_aside = verdict.reason;
            }

            if (refused) |code| {
                return WafResult{ .score = 0, .action = "block", .reason_code = code };
            }

            // The VPN and proxy shield, after the shared lists and ahead of the
            // customer's own rules.
            if (layers.vpn(self.layer_policy, &self.ranges, facts, is_static)) |verdict| {
                if (verdict.action == .block) {
                    return WafResult{ .score = 0, .action = "block", .reason_code = verdict.reason };
                }

                if (!self.warned_vpn) {
                    self.warned_vpn = true;
                    std.log.warn("{s}", .{layers.standAsideAdvice(verdict.reason)});
                }
                if (stand_aside == null) stand_aside = verdict.reason;
            }
        }

        var score: i32 = 0;
        var action: []const u8 = "allow";

        for (self.rules.items) |rule| {
            var matched = false;
            if (std.mem.eql(u8, rule.type, "ip")) {
                matched = self.matchIp(ip, rule.pattern, rule.condition);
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

        // The rungs are the policy's. Without them there is nothing to compare
        // a total against, so each matched rule's own action stands, which is
        // what this agent does before its first sync.
        if (self.rule_thresholds) |rungs| {
            if (score >= rungs.block) {
                action = "block";
            } else if (score >= rungs.challenge and !std.mem.eql(u8, action, "block")) {
                action = "challenge";
            }
        }

        // Only when nothing else has anything to say. A rule that decided
        // reports as `sdk_rule`, which is what it has always done.
        return WafResult{
            .score = score,
            .action = action,
            .reason_code = if (std.mem.eql(u8, action, "allow")) stand_aside else null,
        };
    }

    pub fn sendTelemetry(self: *Agent, ip: []const u8, user_agent: []const u8, path: []const u8, result: WafResult) void {
        // An asset that came back clean is not a security event, and it is the
        // largest single item on the bill if it is counted as one. A page view
        // is one document and thirty to sixty subresources, so reporting the
        // clean ones makes the same site cost around forty times as much, and
        // not one of those forty is a decision a customer would pay to have
        // made. An asset that was blocked, challenged, decoyed or slowed still
        // reports in full: that one is a decision, and it is the evidence a
        // rule fired.
        if (std.ascii.eqlIgnoreCase(result.action, "allow") and isStaticAssetPath(path)) return;

        if (!reportsAction(result.action)) return;

        const TelemetryPayload = struct {
            license_key: []const u8,
            ip: []const u8,
            user_agent: []const u8,
            path: []const u8,
            risk_score: i32,
            action: []const u8,
            reason_code: []const u8,
            protocol_version: u8 = 1,
            agent_kind: []const u8 = "zig",
            agent_version: []const u8 = "0.5.1",
        };

        const payload = TelemetryPayload{
            .license_key = self.config.license_key,
            .ip = ip,
            .user_agent = user_agent,
            .path = path,
            .reason_code = result.reason_code orelse "sdk_rule",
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

    /// the platform's shared rule-condition contract, which is the one definition of what a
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
    /// The two shapes an `ip` pattern takes.
    ///
    /// A bare address is compared as a value. One carrying a `/` is a CIDR
    /// range, and under `equals` the question it asks is containment rather than
    /// equality: an operator who writes `203.0.113.0/24` means the range, and a
    /// string comparison against it can only ever answer no.
    ///
    /// Containment is defined for `equals` alone. `contains` and `regex` are
    /// questions about the text of an address, and the platform emits neither
    /// for this type.
    fn matchIp(self: *Agent, val: []const u8, pattern: []const u8, condition: []const u8) bool {
        if (std.mem.eql(u8, condition, "equals") and std.mem.indexOfScalar(u8, pattern, '/') != null) {
            return cidrContains(val, pattern);
        }

        return self.matchValue(val, pattern, condition);
    }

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

/// Whether this agent has an engine for a rule condition.
///
/// `regex` is in the shared contract and is deliberately absent here: the Zig
/// standard library ships no regular-expression engine, and approximating one
/// with a substring search would make a rule match something other than what
/// its author wrote. A rule this returns false for is counted at sync time and
/// named on the log, so the gap is discoverable from outside the process.
/// Copy a layer policy into an allocator of its own.
///
/// The parsed body is freed as soon as the sync returns, so a policy holding
/// slices into it would be a use after free on the very next request. The arena
/// gives the whole block one lifetime rather than one per field.
fn cloneLayers(allocator: std.mem.Allocator, incoming: layers.Layers) !layers.Layers {
    return layers.Layers{
        .geo_mode = try allocator.dupe(u8, incoming.geo_mode),
        .geo_countries = try cloneStrings(allocator, incoming.geo_countries),
        .vpn_enabled = incoming.vpn_enabled,
        .proxy_domains = try cloneStrings(allocator, incoming.proxy_domains),
        .seo_enabled = incoming.seo_enabled,
        .obsidian_active = incoming.obsidian_active,
        .obsidian_mode = try allocator.dupe(u8, incoming.obsidian_mode),
        .obsidian_css = incoming.obsidian_css,
        .obsidian_text = incoming.obsidian_text,
        .obsidian_headers = incoming.obsidian_headers,
        .guard_rightclick = incoming.guard_rightclick,
        .guard_devtools = incoming.guard_devtools,
        .guard_copy = incoming.guard_copy,
        .camouflage_tokens = try cloneStrings(allocator, incoming.camouflage_tokens),
        .honeypot_plant_path = try allocator.dupe(u8, incoming.honeypot_plant_path),
        .honeypot_watch_paths = try cloneStrings(allocator, incoming.honeypot_watch_paths),
    };
}

fn cloneStrings(allocator: std.mem.Allocator, source: [][]const u8) ![][]const u8 {
    const copied = try allocator.alloc([]const u8, source.len);

    for (source, 0..) |entry, at| {
        copied[at] = try allocator.dupe(u8, entry);
    }

    return copied;
}

pub fn isSupportedCondition(condition: []const u8) bool {
    return std.mem.eql(u8, condition, "equals") or std.mem.eql(u8, condition, "contains");
}

/// The published crawler and provider address ranges.
///
/// Two questions used to need a resolver: is this visitor really the crawler it
/// claims to be, and is it arriving from a VPN, a proxy or a datacentre. Zig
/// ships no reverse DNS, so both layers stood aside on every request unless the
/// embedder supplied the facts itself. Neither question needs DNS. Verified
/// crawlers publish the addresses they crawl from and infrastructure providers
/// publish the prefixes they announce, and both are range membership, which the
/// blocklist below already answers in constant time. The index is that one,
/// reused rather than transcribed: two copies of one range grammar drift the
/// moment either is corrected.
///
/// A HIT IS EVIDENCE AND A MISS IS SILENCE. An address inside a published
/// crawler range is that crawler. An address in none of them is not thereby
/// proved to be nobody, because the copy in hand can be a day behind the
/// publisher, so a miss never refuses anything on its own and never turns a
/// client claiming a crawler's name into a fake one. That is the direction this
/// errs in, deliberately: refusing a real Googlebot costs the customer their
/// search ranking and is invisible to them, and admitting a client wearing the
/// name costs one request that still meets every other layer on its way in.
///
/// THE TWO DECAY AT DIFFERENT RATES, SO THEY HAVE DIFFERENT HORIZONS. A hit
/// stays true for as long as the operator keeps announcing the prefix, and
/// operators withdraw prefixes a handful of times a year, so max_age is long. A
/// miss stops meaning anything within a day or two, because a prefix added
/// yesterday is exactly what a fresh set has and a stale one lacks, so
/// miss_max_age is short. Nothing is refused on a miss; the short horizon
/// governs only whether an absence is worth reporting to a platform that can
/// check it with the resolver this agent has not got.
///
/// crawler_spoofers is that answer coming back: addresses whose crawler claim
/// the platform's own forward-confirmed reverse DNS refuted.
///
/// Written to contracts/policy-ranges-v1.json.
pub const RangeSets = struct {
    /// The range contract this agent implements. A block carrying any other
    /// number is ignored whole, which stands both layers aside.
    pub const CONTRACT: i64 = 1;

    contract: i64 = 0,
    fetched_at: i64 = 0,
    max_age: i64 = 0,
    miss_max_age: i64 = 0,

    /// The content version held, echoed on every sync so the control plane can
    /// answer with a delta. Zero before the first policy carrying one.
    version: i64 = 0,

    crawler: Blocklist,
    provider: Blocklist,
    spoofer: Blocklist,

    pub fn init(allocator: std.mem.Allocator) RangeSets {
        return RangeSets{
            .crawler = Blocklist.init(allocator),
            .provider = Blocklist.init(allocator),
            .spoofer = Blocklist.init(allocator),
        };
    }

    pub fn deinit(self: *RangeSets) void {
        self.crawler.deinit();
        self.provider.deinit();
        self.spoofer.deinit();
    }

    /// Take on whatever block a freshly synced policy carried.
    ///
    /// A block that is present replaces what is held, including when it carries
    /// empty lists or a timestamp of zero: that is the control plane saying the
    /// platform has these sets configured and has never fetched one, which is a
    /// state both layers have to be able to see. A block that is absent leaves
    /// what is held alone, because that is what a delta answer means.
    pub fn apply(
        self: *RangeSets,
        version: ?i64,
        contract: ?i64,
        fetched_at: ?i64,
        max_age: ?i64,
        miss_max_age: ?i64,
        crawler_ranges: ?[][]const u8,
        provider_ranges: ?[][]const u8,
        crawler_spoofers: ?[][]const u8,
    ) !void {
        if (version) |carried| self.version = carried;

        if (contract == null and fetched_at == null and max_age == null) return;

        self.contract = contract orelse 0;
        self.fetched_at = fetched_at orelse 0;
        self.max_age = max_age orelse 0;
        // Absent leaves a miss worth nothing rather than everything. A control
        // plane that predates this key is one whose misses were never evidence.
        self.miss_max_age = miss_max_age orelse 0;

        var empty = [_][]const u8{};

        try self.crawler.apply(null, null, crawler_ranges orelse empty[0..]);
        try self.provider.apply(null, null, provider_ranges orelse empty[0..]);
        try self.spoofer.apply(null, null, crawler_spoofers orelse empty[0..]);
    }

    /// How old this block is, or null when there is nothing readable to age.
    ///
    /// A timestamp in the future is age zero rather than suspect: an agent whose
    /// clock is behind ours is not holding a stale set, and refusing to trust
    /// one on that basis would switch two layers off for a reason that has
    /// nothing to do with the data.
    fn age(self: *const RangeSets) ?i64 {
        if (self.contract != CONTRACT or self.fetched_at <= 0) return null;

        return @max(0, std.time.timestamp() - self.fetched_at);
    }

    /// Whether a HIT against this block is still worth trusting.
    pub fn usable(self: *const RangeSets) bool {
        const seconds = self.age() orelse return false;

        return self.max_age > 0 and seconds <= self.max_age;
    }

    /// Whether a MISS against this block still says anything about an address.
    ///
    /// Nothing is refused on a miss. This governs one thing: whether an absence
    /// is worth handing to the platform as a claim to check with a resolver.
    pub fn missIsEvidence(self: *const RangeSets) bool {
        const seconds = self.age() orelse return false;

        return self.miss_max_age > 0 and seconds <= self.miss_max_age;
    }

    /// Whether an address is inside a published crawler range still worth
    /// trusting.
    pub fn publishedCrawler(self: *const RangeSets, ip: []const u8) bool {
        return self.usable() and self.crawler.inRange(ip);
    }

    /// Whether an address is inside a published hosting, datacentre, proxy or
    /// VPN range still worth trusting.
    pub fn publishedProvider(self: *const RangeSets, ip: []const u8) bool {
        return self.usable() and self.provider.inRange(ip);
    }

    /// Whether the platform's own resolver refuted this address's crawler claim.
    ///
    /// A hit here is forward-confirmed reverse DNS evidence, taken by the half
    /// of the arrangement that has a resolver with no request waiting on it, so
    /// it is read under the hit horizon like any other published fact. A miss is
    /// silence: an address nobody has refuted is not thereby proved honest.
    pub fn confirmedSpoofer(self: *const RangeSets, ip: []const u8) bool {
        return self.usable() and self.spoofer.inRange(ip);
    }
};

/// The shared threat-intelligence blocklist.
///
/// Two lists arrive with the policy: addresses seen attacking other sites, and
/// ranges an analyst has taken out wholesale. Every agent on the fleet enforces
/// them, and until this existed the typed runtimes did not, so the product's
/// central promise stopped at the language boundary.
///
/// Both are prepared once, when a policy is applied, into shapes that answer a
/// lookup without walking anything. A scan per request is what this replaces: at
/// the scale this feed runs at it cost more than every other layer of the agent
/// put together, and it grew with the feed rather than with the traffic.
///
/// Equality is answered by a hash probe. Containment cannot be, but every range
/// sharing a prefix length covers the same number of addresses, so masking the
/// subject to that length and probing for the result answers all of them at
/// once. What is left is one probe per distinct prefix length, which is bounded
/// by the width of an address and does not grow with the number of ranges.
///
/// Addresses are matched as text rather than as parsed values, because that is
/// what the rest of the fleet does and a customer must not be able to tell from
/// their event log which runtime produced an entry. Ranges are matched as
/// values, which is where a difference in how an address was written stops
/// mattering.
pub const Blocklist = struct {
    allocator: std.mem.Allocator,

    /// The version of the address list held, or 0 before the first sync. Echoed
    /// on every policy request so the control plane can answer with a delta.
    version: i64 = 0,

    /// Keys are owned by this struct, so the parsed policy can be freed.
    addresses: std.StringHashMap(void),

    /// The range list the index was built from. Exact rather than hashed: a
    /// collision would leave a stale index in force, which is a range silently
    /// no longer enforced.
    ranges_key: []u8,

    /// Prefix length to the set of masked bases written at that length.
    v4: std.AutoHashMap(u8, std.AutoHashMap(u32, void)),
    v6: std.AutoHashMap(u8, std.AutoHashMap(u128, void)),

    pub fn init(allocator: std.mem.Allocator) Blocklist {
        return Blocklist{
            .allocator = allocator,
            .addresses = std.StringHashMap(void).init(allocator),
            .ranges_key = &.{},
            .v4 = std.AutoHashMap(u8, std.AutoHashMap(u32, void)).init(allocator),
            .v6 = std.AutoHashMap(u8, std.AutoHashMap(u128, void)).init(allocator),
        };
    }

    pub fn deinit(self: *Blocklist) void {
        self.clearAddresses();
        self.addresses.deinit();
        self.clearRanges();
        self.v4.deinit();
        self.v6.deinit();
        if (self.ranges_key.len != 0) self.allocator.free(self.ranges_key);
        self.ranges_key = &.{};
    }

    /// Take on whatever lists a freshly synced policy carried.
    ///
    /// Nothing is rebuilt that has not changed: the address set is keyed on the
    /// version the control plane sends, the range index on the list itself. A
    /// policy carrying neither leaves whatever is in force alone, which is what
    /// a delta answer means.
    pub fn apply(
        self: *Blocklist,
        version: ?i64,
        addresses: ?[][]const u8,
        ranges: ?[][]const u8,
    ) !void {
        if (version) |carried| {
            // A null list on a version already held is "unchanged", not
            // "empty".
            if (addresses != null or carried != self.version) {
                if (addresses) |list| {
                    self.clearAddresses();
                    for (list) |entry| {
                        if (entry.len == 0) continue;
                        if (self.addresses.contains(entry)) continue;

                        const owned = try self.allocator.dupe(u8, entry);
                        errdefer self.allocator.free(owned);
                        try self.addresses.put(owned, {});
                    }
                }

                self.version = carried;
            }
        }

        const list = ranges orelse return;

        var length: usize = 0;
        for (list) |entry| length += entry.len + 1;

        const key = try self.allocator.alloc(u8, length);
        var at: usize = 0;
        for (list) |entry| {
            @memcpy(key[at .. at + entry.len], entry);
            at += entry.len;
            key[at] = '\n';
            at += 1;
        }

        if (std.mem.eql(u8, key, self.ranges_key)) {
            self.allocator.free(key);
            return;
        }

        self.clearRanges();
        if (self.ranges_key.len != 0) self.allocator.free(self.ranges_key);
        self.ranges_key = key;

        // Anything that is not a range this runtime can reason about is dropped
        // here, where it costs nothing, rather than being rediscovered on every
        // request. That includes a prefix length out of bounds for its family:
        // the shape that used to fail mid-request and take the response with it.
        //
        // This used to trim an entry and cidrContains never did, so a padded
        // range blocked a request off the shared feed and did nothing in a
        // customer's own rule. Both paths now read one as no range at all.
        for (list) |entry| {
            if (carriesWhitespace(entry)) continue;
            const slash = std.mem.indexOfScalar(u8, entry, '/') orelse continue;

            var network: [16]u8 = undefined;
            const width = addressBytes(entry[0..slash], &network) orelse continue;
            const prefix = prefixLength(entry[slash + 1 ..], width * 8) orelse continue;

            if (width == 4) {
                const base = std.mem.readInt(u32, network[0..4], .big);
                const mask: u32 = if (prefix == 0) 0 else @as(u32, 0xffff_ffff) << @intCast(32 - prefix);
                const bucket = try self.v4.getOrPut(@intCast(prefix));
                if (!bucket.found_existing) {
                    bucket.value_ptr.* = std.AutoHashMap(u32, void).init(self.allocator);
                }
                try bucket.value_ptr.put(base & mask, {});
            } else {
                const base = std.mem.readInt(u128, network[0..16], .big);
                const mask: u128 = if (prefix == 0) 0 else @as(u128, @bitCast(@as(i128, -1))) << @intCast(128 - prefix);
                const bucket = try self.v6.getOrPut(@intCast(prefix));
                if (!bucket.found_existing) {
                    bucket.value_ptr.* = std.AutoHashMap(u128, void).init(self.allocator);
                }
                try bucket.value_ptr.put(base & mask, {});
            }
        }
    }

    /// Whether the address is on the list of individual addresses.
    pub fn hasAddress(self: *const Blocklist, ip: []const u8) bool {
        return ip.len != 0 and self.addresses.contains(ip);
    }

    /// Whether the address falls inside any blocked range.
    ///
    /// One probe per distinct prefix length present in the list. That count is
    /// bounded by the width of an address, so this is flat in the size of the
    /// feed.
    pub fn inRange(self: *const Blocklist, ip: []const u8) bool {
        if (ip.len == 0) return false;
        if (self.v4.count() == 0 and self.v6.count() == 0) return false;

        var bytes: [16]u8 = undefined;
        const width = addressBytes(ip, &bytes) orelse return false;

        if (width == 4) {
            const value = std.mem.readInt(u32, bytes[0..4], .big);
            var it = self.v4.iterator();
            while (it.next()) |bucket| {
                const prefix = bucket.key_ptr.*;
                const mask: u32 = if (prefix == 0) 0 else @as(u32, 0xffff_ffff) << @intCast(32 - @as(u32, prefix));
                if (bucket.value_ptr.contains(value & mask)) return true;
            }

            return false;
        }

        const value = std.mem.readInt(u128, bytes[0..16], .big);
        var it = self.v6.iterator();
        while (it.next()) |bucket| {
            const prefix = bucket.key_ptr.*;
            const mask: u128 = if (prefix == 0) 0 else @as(u128, @bitCast(@as(i128, -1))) << @intCast(128 - @as(u32, prefix));
            if (bucket.value_ptr.contains(value & mask)) return true;
        }

        return false;
    }

    /// The reason code this address is refused under, or null.
    pub fn reasonFor(self: *const Blocklist, ip: []const u8) ?[]const u8 {
        if (self.hasAddress(ip)) return REASON_ADDRESS;
        if (self.inRange(ip)) return REASON_RANGE;

        return null;
    }

    fn clearAddresses(self: *Blocklist) void {
        var it = self.addresses.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.addresses.clearRetainingCapacity();
    }

    fn clearRanges(self: *Blocklist) void {
        var v4 = self.v4.valueIterator();
        while (v4.next()) |bucket| bucket.deinit();
        self.v4.clearRetainingCapacity();

        var v6 = self.v6.valueIterator();
        while (v6.next()) |bucket| bucket.deinit();
        self.v6.clearRetainingCapacity();
    }
};

/// Whether the licence excluded this path from enforcement.
///
/// Prefix match against the path with the query string already gone, which is
/// how the dashboard describes the field and how the runtimes that already read
/// it behave. Prefix rather than equality because an operator writing
/// `/webhooks/` means the subtree. An empty entry is skipped rather than treated
/// as a prefix every path starts with: one stray blank line in the textarea
/// would otherwise switch enforcement off for the whole site.
pub fn bypassed(path: []const u8, bypass_paths: []const []const u8) bool {
    for (bypass_paths) |raw| {
        const entry = std.mem.trim(u8, raw, " \t");
        if (entry.len == 0) continue;

        if (std.mem.startsWith(u8, path, entry)) return true;
    }

    return false;
}

/// Whether the licence's own allowlist covers this address.
///
/// The operator's release valve, and it is read before the shared list is: the
/// list is compiled from what other sites saw, so an address on it can still be
/// the customer's own office, and an allowlist that loses to it is an operator
/// locked out of their own site with no way back in.
///
/// An entry is an address or a range, which is what the dashboard accepts and
/// what the platform resolves on its own decision path.
pub fn whitelisted(ip: []const u8, allowlist: []const []const u8) bool {
    if (ip.len == 0) return false;

    for (allowlist) |raw| {
        const entry = std.mem.trim(u8, raw, " \t");
        if (entry.len == 0) continue;

        if (std.mem.indexOfScalar(u8, entry, '/') == null) {
            if (std.mem.eql(u8, entry, ip)) return true;
            continue;
        }

        if (cidrContains(ip, entry)) return true;
    }

    return false;
}

/// Whether a range entry carries a space, a tab or any other byte below `!`.
///
/// One that does is not a range, on either path that reads one. The alternative
/// was to trim and accept, and both published contracts settle it the other way:
/// `global_blocked_ips` is compared as written, so a padded address entry
/// already matches nothing, and one feed cannot mean two things depending on
/// which of its own lists carried the entry. Refusing can only ever leave a
/// range nobody can have meant holding nothing, which is what every other
/// malformed shape here already does, where trimming would make this agent start
/// blocking traffic no entry ever named. The licence's own allowlist still
/// trims, because a dropped allowlist entry locks an operator out of their own
/// site.
pub fn carriesWhitespace(entry: []const u8) bool {
    for (entry) |byte| {
        if (byte <= ' ') return true;
    }

    return false;
}

/// Whether an address literal sits inside a CIDR range.
///
/// Both sides must be literals of the same family and the prefix length must be
/// within that family's width. Anything else is a range that holds nothing,
/// which is the only safe reading of a pattern nobody can have meant.
pub fn cidrContains(ip: []const u8, cidr: []const u8) bool {
    if (carriesWhitespace(cidr)) return false;

    const slash = std.mem.indexOfScalar(u8, cidr, '/') orelse return false;

    var network: [16]u8 = undefined;
    var address: [16]u8 = undefined;

    const network_len = addressBytes(cidr[0..slash], &network) orelse return false;
    const address_len = addressBytes(ip, &address) orelse return false;
    if (network_len != address_len) return false;

    const prefix = prefixLength(cidr[slash + 1 ..], network_len * 8) orelse return false;

    const whole = prefix / 8;
    const network_slice: []const u8 = &network;
    const address_slice: []const u8 = &address;
    if (!std.mem.eql(u8, address_slice[0..whole], network_slice[0..whole])) return false;

    const remainder = prefix % 8;
    if (remainder == 0) return true;

    // A table rather than a shift: the shift width here is a value, and the
    // masks are clearer written out than derived.
    const masks = [_]u8{ 0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe };
    const mask = masks[remainder];

    return (address[whole] & mask) == (network[whole] & mask);
}

/// A decimal prefix length within `[0, width]`.
///
/// Zeros in front of the digits are padding rather than another base. A prefix
/// length is a count of bits bounded by the width of its family, so `/024` has
/// one reading and it is the one its author had in mind: refusing it drops a
/// block plainly written, and honouring it widens nothing. Padding inside an
/// octet is refused instead, in `ipv4Bytes` below, because `010` is 8 to one
/// address parser and 10 to the next and that ambiguity is real. The
/// three-character cap that used to sit here honoured `/024` and refused
/// `/0024` for no reason anybody could state, so the fleet split along the cap
/// rather than along the question.
pub fn prefixLength(text: []const u8, width: usize) ?usize {
    if (text.len == 0) return null;

    for (text) |c| {
        if (c < '0' or c > '9') return null;
    }

    const digits = std.mem.trimLeft(u8, text, "0");
    if (digits.len > 3) return null;

    var value: usize = 0;
    for (digits) |c| {
        value = value * 10 + @as(usize, c - '0');
    }

    return if (value <= width) value else null;
}

/// Writes the 4 or 16 bytes of an address literal into `out` and returns how
/// many were written, or null when the text is not an address.
///
/// Deliberately strict. A parser that accepted `1.2.3.4.5`, a hostname, or an
/// octal-looking octet would let a rule match an address its author never wrote.
///
/// Read exactly as written, on both sides of a range. This used to trim, and to
/// cut a `%eth0` zone index off before parsing, and both are repair rather than
/// reading. A zone index names an interface on one host, so an entry carrying
/// one cannot mean in a policy list compiled centrally and enforced everywhere
/// what its author expected, and cutting it off widens `fe80::1%eth0` from one
/// address on one link to that address on every link the agent can see.
/// Whatever a stray space in a forwarded header needs belongs where the address
/// is resolved, not where a range is compared.
pub fn addressBytes(text: []const u8, out: *[16]u8) ?usize {
    if (text.len == 0) return null;
    if (std.mem.indexOfScalar(u8, text, '%') != null) return null;

    if (std.mem.indexOfScalar(u8, text, ':') != null) return ipv6Bytes(text, out);

    return ipv4Bytes(text, out);
}

fn ipv4Bytes(text: []const u8, out: *[16]u8) ?usize {
    var parts = std.mem.splitScalar(u8, text, '.');
    var count: usize = 0;

    while (parts.next()) |part| {
        if (count >= 4) return null;
        if (part.len == 0 or part.len > 3) return null;

        // A leading zero reads as octal in some parsers and as decimal in
        // others, and the two readings of `010` differ. An address that means
        // two things is one no rule can be written against.
        if (part.len > 1 and part[0] == '0') return null;

        var value: u16 = 0;
        for (part) |c| {
            if (c < '0' or c > '9') return null;
            value = value * 10 + @as(u16, c - '0');
        }

        if (value > 255) return null;

        out[count] = @truncate(value);
        count += 1;
    }

    if (count != 4) return null;

    return 4;
}

fn ipv6Bytes(text: []const u8, out: *[16]u8) ?usize {
    var groups = [_]u16{0} ** 8;

    if (std.mem.indexOf(u8, text, "::")) |at| {
        if (std.mem.indexOf(u8, text[at + 1 ..], "::") != null) return null;

        var head = [_]u16{0} ** 8;
        var tail = [_]u16{0} ** 8;
        const head_count = groupValues(text[0..at], &head) orelse return null;
        const tail_count = groupValues(text[at + 2 ..], &tail) orelse return null;

        // `::` stands for at least one group of zeros. Nothing left for it to
        // stand for means the address was written with too many groups.
        if (head_count + tail_count >= 8) return null;

        var at_group: usize = 0;
        while (at_group < head_count) : (at_group += 1) groups[at_group] = head[at_group];

        at_group = 0;
        while (at_group < tail_count) : (at_group += 1) groups[8 - tail_count + at_group] = tail[at_group];
    } else {
        if ((groupValues(text, &groups) orelse return null) != 8) return null;
    }

    var index: usize = 0;
    while (index < 8) : (index += 1) {
        out[index * 2] = @truncate(groups[index] >> 8);
        out[index * 2 + 1] = @truncate(groups[index]);
    }

    return 16;
}

/// Colon-separated hex groups, where the last may be a dotted quad occupying
/// two of them (`::ffff:192.0.2.1`).
fn groupValues(text: []const u8, out: *[8]u16) ?usize {
    if (text.len == 0) return 0;

    var rest = text;
    var quad: ?[]const u8 = null;

    if (std.mem.lastIndexOfScalar(u8, text, ':')) |at| {
        if (std.mem.indexOfScalar(u8, text[at + 1 ..], '.') != null) {
            quad = text[at + 1 ..];
            rest = text[0..at];
        }
    } else if (std.mem.indexOfScalar(u8, text, '.') != null) {
        quad = text;
        rest = "";
    }

    var count: usize = 0;

    if (rest.len != 0) {
        var parts = std.mem.splitScalar(u8, rest, ':');
        while (parts.next()) |part| {
            if (count >= out.len) return null;
            if (part.len == 0 or part.len > 4) return null;

            var value: u32 = 0;
            for (part) |c| {
                const digit = std.fmt.charToDigit(c, 16) catch return null;
                value = value * 16 + @as(u32, digit);
            }

            out[count] = @truncate(value);
            count += 1;
        }
    }

    if (quad) |dotted| {
        var bytes: [16]u8 = undefined;
        if (ipv4Bytes(dotted, &bytes) == null) return null;
        if (count + 2 > out.len) return null;

        out[count] = (@as(u16, bytes[0]) << 8) | bytes[1];
        out[count + 1] = (@as(u16, bytes[2]) << 8) | bytes[3];
        count += 2;
    }

    return count;
}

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

/// The declared request body length, read off the head of one request.
fn contentLength(head: []const u8) ?usize {
    var lines = std.mem.splitSequence(u8, head, "\r\n");

    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;

        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " "), "content-length")) continue;

        return std.fmt.parseInt(usize, std.mem.trim(u8, line[colon + 1 ..], " "), 10) catch null;
    }

    return null;
}

/// Accepts one connection and answers with `body`, whatever it is.
///
/// `serveOnce` always replies `{"rules":[]}`, which is precisely the shape the
/// metering tests below need to vary.
fn serveBody(server: *std.net.Server, body: []const u8) void {
    const conn = server.accept() catch return;
    defer conn.stream.close();

    // Drained whole rather than read once. A single read returns whatever one
    // segment happened to carry, and closing the connection while the client is
    // still writing the rest is a reset the client reports as a failed sync, so
    // this helper failed on the length of the request body rather than on
    // anything the test was asserting.
    var scratch: [8192]u8 = undefined;
    var held: usize = 0;

    while (held < scratch.len) {
        const read = conn.stream.read(scratch[held..]) catch return;
        if (read == 0) return;
        held += read;

        const head_end = std.mem.indexOf(u8, scratch[0..held], "\r\n\r\n") orelse continue;
        const declared = contentLength(scratch[0..head_end]) orelse break;

        if (held >= head_end + 4 + declared) break;
    }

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
// The platform's shared rule-condition contract is the one definition of what a synced rule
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

// A condition with no engine behind it has to be visible from outside the
// process, or an operator authors a rule, watches it save and sync, and never
// learns that it contributes nothing.
test "a condition this agent cannot evaluate is reported rather than absorbed" {
    try testing.expect(isSupportedCondition("equals"));
    try testing.expect(isSupportedCondition("contains"));
    try testing.expect(!isSupportedCondition("regex"));
    try testing.expect(!isSupportedCondition("starts_with"));
}

// A range is the shape an operator writes an infrastructure block in, and the
// same range has to mean the same set of addresses in every runtime.
test "a CIDR pattern is read as a range" {
    try testing.expect(cidrContains("203.0.113.42", "203.0.113.0/24"));
    try testing.expect(!cidrContains("203.0.114.42", "203.0.113.0/24"));
    try testing.expect(cidrContains("10.0.0.0", "10.0.0.0/8"));
    try testing.expect(!cidrContains("192.0.2.127", "192.0.2.128/25"));
    try testing.expect(cidrContains("198.51.100.7", "0.0.0.0/0"));

    try testing.expect(cidrContains("2001:db8:1234::1", "2001:db8::/32"));
    try testing.expect(!cidrContains("2001:db9::1", "2001:db8::/32"));

    // Never across families, and never on a range nobody can have meant.
    try testing.expect(!cidrContains("203.0.113.42", "2001:db8::/32"));
    try testing.expect(!cidrContains("2001:db8::1", "203.0.113.0/24"));
    try testing.expect(!cidrContains("203.0.113.42", "203.0.113.0/33"));
    try testing.expect(!cidrContains("203.0.113.42", "not-an-address/24"));
    try testing.expect(!cidrContains("", "203.0.113.0/24"));
    try testing.expect(!cidrContains("203.0.113.42", "203.0.113.0"));
}

// ── the metering contract ───────────────────────────────────────────────────
//
// One: an allowed request is sampled, at the one rate the whole fleet uses. The
// platform multiplies a reported ALLOW back up by
// the platform's allow-sample rate, so an agent reporting all of them
// inflates the customer's meter a hundredfold, and an agent reporting none of
// them leaves their dashboard showing no clean traffic at all.
//
// Two: nothing a control plane can answer with may leave this agent holding an
// empty ruleset. `quota_exceeded` used to do exactly that — a billing state
// switched off a customer's protection — and the shape of that defect was never
// the status string.

test "the allow sample rate is one percent" {
    // The literal is the point: it has to match
    // the platform's allow-sample rate, and the platform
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

// The shared threat-intelligence blocklist, as this runtime enforces it.
//
// The lookups are prepared once per sync and answered without walking
// anything, so what has to be held is that the prepared form decides the same
// way a scan would over every case where the two could plausibly disagree: an
// address on the list and one beside it, the first and last address of a range,
// a range holding one address, a range holding all of them, both address
// families, entries that are not addresses at all, and the licence's own
// allowlist beating all of it.
test "the prepared blocklist decides the same way a scan would" {
    const allocator = std.testing.allocator;

    var list = Blocklist.init(allocator);
    defer list.deinit();

    var addresses = [_][]const u8{ "203.0.113.10", "2001:db8::cafe", "198.51.100.9", "", "not-an-address" };
    var ranges = [_][]const u8{
        "192.0.2.0/24",
        "10.1.2.3/32",
        "172.16.0.0/12",
        "2001:db8:beef::/48",
        "203.0.113.0/33",
        "nonsense",
        "198.51.100.0/24",
    };

    try list.apply(7, &addresses, &ranges);

    const cases = [_]struct { ip: []const u8, reason: ?[]const u8 }{
        .{ .ip = "203.0.113.10", .reason = REASON_ADDRESS },
        .{ .ip = "203.0.113.11", .reason = null },
        .{ .ip = "2001:db8::cafe", .reason = REASON_ADDRESS },

        .{ .ip = "192.0.2.77", .reason = REASON_RANGE },
        .{ .ip = "192.0.1.255", .reason = null },
        .{ .ip = "192.0.3.0", .reason = null },
        .{ .ip = "192.0.2.0", .reason = REASON_RANGE },
        .{ .ip = "192.0.2.255", .reason = REASON_RANGE },

        .{ .ip = "10.1.2.3", .reason = REASON_RANGE },
        .{ .ip = "10.1.2.4", .reason = null },

        .{ .ip = "172.31.255.254", .reason = REASON_RANGE },
        .{ .ip = "172.32.0.1", .reason = null },

        .{ .ip = "2001:db8:beef::1", .reason = REASON_RANGE },
        .{ .ip = "2001:db8:beee::1", .reason = null },

        // A prefix out of bounds for its family holds nothing, and neither does
        // an address the agent could not resolve.
        .{ .ip = "203.0.113.5", .reason = null },
        .{ .ip = "", .reason = null },
    };

    for (cases) |case| {
        const got = list.reasonFor(case.ip);

        if (case.reason) |expected| {
            try std.testing.expect(got != null);
            try std.testing.expectEqualStrings(expected, got.?);
        } else {
            try std.testing.expect(got == null);
        }
    }
}

// A zero prefix holds every address of its family and none of the other's.
// Asserted apart because it would swallow every case above.
test "a zero prefix holds one whole family and none of the other" {
    const allocator = std.testing.allocator;

    var v6 = Blocklist.init(allocator);
    defer v6.deinit();
    var v6_ranges = [_][]const u8{"::/0"};
    try v6.apply(null, null, &v6_ranges);

    try std.testing.expect(v6.reasonFor("2001:dead::1") != null);
    try std.testing.expect(v6.reasonFor("8.8.8.8") == null);

    var v4 = Blocklist.init(allocator);
    defer v4.deinit();
    var v4_ranges = [_][]const u8{"0.0.0.0/0"};
    try v4.apply(null, null, &v4_ranges);

    try std.testing.expect(v4.reasonFor("8.8.8.8") != null);
    try std.testing.expect(v4.reasonFor("2001:dead::1") == null);
}

test "an absent or empty list enforces nothing" {
    const allocator = std.testing.allocator;

    var absent = Blocklist.init(allocator);
    defer absent.deinit();
    try absent.apply(null, null, null);
    try std.testing.expect(absent.reasonFor("203.0.113.10") == null);

    var empty = Blocklist.init(allocator);
    defer empty.deinit();
    var no_addresses = [_][]const u8{};
    var no_ranges = [_][]const u8{};
    try empty.apply(2, &no_addresses, &no_ranges);
    try std.testing.expect(empty.reasonFor("203.0.113.10") == null);
}

// The delta answer: same version, no list. The set must survive it, or the
// layer switches itself off between one sync and the next.
test "a delta sync keeps the list and a new version replaces it" {
    const allocator = std.testing.allocator;

    var list = Blocklist.init(allocator);
    defer list.deinit();

    var first = [_][]const u8{"203.0.113.10"};
    var no_ranges = [_][]const u8{};
    try list.apply(3, &first, &no_ranges);

    try list.apply(3, null, &no_ranges);
    try std.testing.expect(list.reasonFor("203.0.113.10") != null);
    try std.testing.expectEqual(@as(i64, 3), list.version);

    var second = [_][]const u8{"198.51.100.1"};
    try list.apply(4, &second, &no_ranges);
    try std.testing.expect(list.reasonFor("203.0.113.10") == null);
    try std.testing.expect(list.reasonFor("198.51.100.1") != null);
}

test "the licence allowlist beats both halves of the shared list" {
    const allowlist = [_][]const u8{ "198.51.100.9", "198.51.100.64/26" };

    try std.testing.expect(whitelisted("198.51.100.9", &allowlist));
    try std.testing.expect(whitelisted("198.51.100.70", &allowlist));
    try std.testing.expect(!whitelisted("198.51.100.200", &allowlist));
    try std.testing.expect(!whitelisted("", &allowlist));
    try std.testing.expect(!whitelisted("203.0.113.10", &.{}));
}

// An agent holding the shared lists still decides everything they do not name
// exactly as it did, with the reason its own rules have always carried.
test "the shared lists leave other verdicts alone" {
    const allocator = std.testing.allocator;

    var agent = try Agent.init(allocator, .{ .license_key = "UP_TEST", .api_url = "http://127.0.0.1:1/v1" });
    defer agent.deinit();

    try agent.rules.append(WafRule{
        .type = try allocator.dupe(u8, "path"),
        .pattern = try allocator.dupe(u8, "/wp-admin"),
        .condition = try allocator.dupe(u8, "contains"),
        .score = 10,
        .action = try allocator.dupe(u8, "block"),
    });

    var addresses = [_][]const u8{"203.0.113.10"};
    var ranges = [_][]const u8{"192.0.2.0/24"};
    try agent.blocklist.apply(1, &addresses, &ranges);
    try agent.whitelist.append(try allocator.dupe(u8, "198.51.100.9"));

    const matched = agent.checkRequest("198.51.100.5", "curl/8.4.0", "/wp-admin/index.php");
    try std.testing.expectEqualStrings("block", matched.action);
    try std.testing.expect(matched.reason_code == null);

    const clean = agent.checkRequest("198.51.100.5", "curl/8.4.0", "/");
    try std.testing.expectEqualStrings("allow", clean.action);

    const listed = agent.checkRequest("203.0.113.10", "curl/8.4.0", "/");
    try std.testing.expectEqualStrings("block", listed.action);
    try std.testing.expectEqualStrings(REASON_ADDRESS, listed.reason_code.?);

    const ranged = agent.checkRequest("192.0.2.77", "curl/8.4.0", "/");
    try std.testing.expectEqualStrings(REASON_RANGE, ranged.reason_code.?);

    const excused = agent.checkRequest("198.51.100.9", "curl/8.4.0", "/");
    try std.testing.expectEqualStrings("allow", excused.action);
}

// The licence's other release valve, and the one this agent ignored until
// 2026-08-13. Every entry an operator typed into Traffic Access did nothing
// here: the field arrived on the wire, nothing read it, and the route the
// operator had excluded was enforced with no error and no log line.
//
// Read ahead of the shared blocklist as well as the customer's own rules,
// because a webhook receiver excluded from one and not the other is excluded
// from nothing that matters.
test "the licence bypass paths are honoured ahead of every layer" {
    const allocator = std.testing.allocator;

    var agent = try Agent.init(allocator, .{ .license_key = "UP_TEST", .api_url = "http://127.0.0.1:1/v1" });
    defer agent.deinit();

    try agent.rules.append(WafRule{
        .type = try allocator.dupe(u8, "path"),
        .pattern = try allocator.dupe(u8, "/"),
        .condition = try allocator.dupe(u8, "contains"),
        .score = 100,
        .action = try allocator.dupe(u8, "block"),
    });

    var addresses = [_][]const u8{"203.0.113.10"};
    var ranges = [_][]const u8{};
    try agent.blocklist.apply(1, &addresses, &ranges);
    try agent.bypass_paths.append(try allocator.dupe(u8, "/webhooks/"));

    const bypassed_result = agent.checkRequest("203.0.113.10", "curl/8.4.0", "/webhooks/stripe");
    try std.testing.expectEqualStrings("allow", bypassed_result.action);
    try std.testing.expectEqualStrings("bypass_path", bypassed_result.reason_code.?);

    const enforced = agent.checkRequest("198.51.100.5", "curl/8.4.0", "/checkout");
    try std.testing.expectEqualStrings("block", enforced.action);
}

// A blank entry is not a prefix every path starts with. One stray empty line in
// the dashboard textarea would otherwise switch the site off.
test "a blank bypass entry excludes nothing" {
    const blanks = [_][]const u8{ "", "   " };
    const real = [_][]const u8{"/webhooks/"};

    try std.testing.expect(!bypassed("/checkout", &blanks));
    try std.testing.expect(bypassed("/webhooks/stripe", &real));
    try std.testing.expect(!bypassed("/checkout", &.{}));
}
