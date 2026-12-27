const std = @import("std");

/// Geo fencing, the VPN and proxy shield, SEO Safety and the Obsidian output
/// layer.
///
/// None of the four reached this agent. A customer could author a geo fence in
/// the dashboard, save it, watch it sync and see nothing happen here, with no
/// event saying the layer had been skipped. The block is opted into by echoing
/// `layers_version`, so an install that predates this file receives the payload
/// it always received.
///
/// THE WHOLE FAMILY IS FAIL-OPEN, and that is a property of this file rather
/// than of any one caller. Nothing here makes a network call or a DNS query:
/// the country and the visitor's reverse DNS name arrive already resolved, and
/// a value that could not be resolved stands its layer aside with a reason code
/// rather than deciding anything.
///
/// WHAT THIS RUNTIME CANNOT RESOLVE FOR ITSELF. Zig's standard library has no
/// reverse DNS, so this agent cannot look up a PTR record and cannot perform
/// forward-confirmed reverse DNS. The VPN shield and the SEO verification
/// therefore stand aside unless the embedder supplies those facts through
/// `checkRequestWithFacts`, and the agent says so once on the log rather than
/// accepting the policy and ignoring it. The geo fence has no such limit: a
/// country header costs nothing and the lookup endpoint is plain HTTP, which
/// this agent already speaks.
///
/// Written to contracts/policy-layers-v1.json.

/// The layer contract this agent implements, echoed on every sync.
pub const VERSION: i64 = 2;

pub const REASON_HONEYPOT = "honeypot";
pub const REASON_SEO_SAFETY = "seo_safety";
pub const REASON_SEO_DISABLED_CRAWLER = "seo_disabled_crawler";
pub const REASON_FAKE_CRAWLER = "fake_crawler";
pub const REASON_SEO_UNVERIFIED = "seo_unverified";
pub const REASON_GEO_SOFT = "geo_soft";
pub const REASON_GEO_UNDETERMINED = "geo_undetermined";
pub const REASON_VPN_PROXY = "vpn_proxy";
pub const REASON_VPN_UNRESOLVED = "vpn_unresolved";

/// The user-agent names a client can claim.
///
/// Not a disclosure and not the scored keyword list: these name the crawlers a
/// site wants, every one is published by its own operator, and a client
/// borrowing one of these names fails verification and is refused harder than
/// an anonymous one would be. duckduckbot marks the list as this one rather
/// than the scored one.
pub const CRAWLER_TOKENS = [_][]const u8{
    "googlebot", "bingbot",             "yandex",     "baiduspider", "duckduckbot", "slurp",
    "applebot",  "facebookexternalhit", "twitterbot", "linkedinbot", "pinterestbot",
};

/// Preview bots that fetch page metadata for link unfurling. They run on cloud
/// infrastructure without consistent reverse DNS, so they are admitted by name
/// while SEO safety is on and never counted as fake crawlers.
pub const SOCIAL_PREVIEW_TOKENS = [_][]const u8{
    "slackbot", "slack-imgproxy", "discordbot", "telegrambot", "whatsapp",
};

/// The reverse DNS suffixes a verified crawler resolves under.
pub const SEO_HOSTS = [_][]const u8{
    "googlebot.com",           "google.com",  "search.msn.com",
    "yandex.ru",               "yandex.net",  "yandex.com",
    "crawl.yahoo.net",         "yahoo.com",   "baidu.com",
    "baidu.jp",                "naver.com",   "seznam.cz",
    "sogou.com",               "duckduckgo.com", "bing.com",
    "facebookexternalhit.com", "facebook.com", "twitterbot.com",
    "twitter.com",             "linkedinbot.com", "linkedin.com",
    "applebot.apple.com",      "apple.com",   "pinterestbot.com",
    "pinterest.com",
};

/// The headers a fronting CDN sets, first non-empty wins.
///
/// Read as sent. Unlike client-address resolution there is no check that the
/// request came from the CDN, so an origin reachable directly lets a client
/// pick its own country. Firewall the origin to the CDN's ranges before relying
/// on geo fencing for anything that matters.
pub const COUNTRY_HEADERS = [_][]const u8{
    "cf-ipcountry",          "x-country-code",  "x-vercel-ip-country",
    "x-azure-geo-country-pc", "x-appengine-country", "geoip-country-code",
    "x-geo-country",         "ci-geoip-country-code",
};

/// The layer policy as the control plane sends it.
///
/// Every field is optional, which is what an agent talking to a control plane
/// that predates the block sees. A null `Layers` means no layer policy has been
/// synced and all four stand aside.
pub const Layers = struct {
    geo_mode: []const u8 = "blacklist",
    geo_countries: [][]const u8 = &.{},
    vpn_enabled: bool = false,
    proxy_domains: [][]const u8 = &.{},
    seo_enabled: bool = false,
    obsidian_active: bool = false,
    obsidian_mode: []const u8 = "compat",
    obsidian_css: bool = false,
    obsidian_text: bool = false,
    obsidian_headers: bool = false,
    guard_rightclick: bool = false,
    guard_devtools: bool = false,
    guard_copy: bool = false,

    /// This licence's own camouflage class names and trap paths. They arrive in
    /// the policy and are deliberately not literals in this package: a trap path
    /// that is the same everywhere is worth one line in a crawler's exclusion
    /// list for every site it will ever visit. This repository is public.
    camouflage_tokens: [][]const u8 = &.{},
    honeypot_plant_path: []const u8 = "",
    honeypot_watch_paths: [][]const u8 = &.{},

    bot_policy_explicit: bool = false,
    bot_action_search_crawlers: []const u8 = "allow",
    bot_action_seo_scanners: []const u8 = "allow",
    bot_action_platform_bots: []const u8 = "allow",
    bot_action_ai_bots: []const u8 = "log",
    bot_action_malicious_scanners: []const u8 = "block",
    bot_action_bad_bots: []const u8 = "challenge",
    sig_google_search: [][]const u8 = &.{},
    sig_search_crawlers: [][]const u8 = &.{},
    sig_seo_scanners: [][]const u8 = &.{},
    sig_platform_bots: [][]const u8 = &.{},
    sig_ai_bots: [][]const u8 = &.{},
    sig_malicious_scanners: [][]const u8 = &.{},
    sig_bad_bots: [][]const u8 = &.{},
};

/// One request as the layers see it, with everything that needs resolving
/// already resolved.
///
/// The three optional facts are the point of the type. Each is null when it
/// could not be resolved, which is a different outcome from a resolved
/// negative; collapsing the two is how a layer ends up refusing a visitor
/// because a lookup failed.
pub const Facts = struct {
    ip: []const u8,
    user_agent: []const u8,
    path: []const u8,
    country: ?[]const u8 = null,
    rdns: ?[]const u8 = null,
    crawler_verified: ?bool = null,
};

/// What one layer decided.
///
/// The difference between `.aside` and a null verdict is the whole design. Null
/// means the layer did not apply and there is nothing to record. `.aside` means
/// it was configured, could not be applied, and said so: the pipeline continues
/// and the reason is carried to whatever is finally reported.
pub const Action = enum { allow, block, aside };

pub const Verdict = struct {
    action: Action,
    reason: []const u8,
};

fn containsAny(haystack: []const u8, needles: []const []const u8) bool {
    for (needles) |needle| {
        if (std.mem.indexOf(u8, haystack, needle) != null) return true;
    }
    return false;
}

fn pathOnly(path: []const u8) []const u8 {
    return if (std.mem.indexOfScalar(u8, path, '?')) |at| path[0..at] else path;
}

/// Lower-cases into a caller-owned buffer, or returns the input untouched when
/// it does not fit. The decision path allocates nothing by design, so the
/// buffer is a fixed size chosen well above any real user agent or hostname.
pub fn lowered(buffer: []u8, text: []const u8) []const u8 {
    if (text.len > buffer.len) return text;
    for (text, 0..) |c, at| buffer[at] = std.ascii.toLower(c);
    return buffer[0..text.len];
}

/// The trap paths. Compared whole rather than by prefix: a path that merely
/// starts like the trap is a different path, and a prefix match would refuse a
/// legitimate route sharing the first characters.
pub fn honeypot(layers: ?Layers, path: []const u8) ?Verdict {
    const policy = layers orelse return null;
    const here = pathOnly(path);

    for (policy.honeypot_watch_paths) |watched| {
        if (watched.len != 0 and std.mem.eql(u8, watched, here)) {
            return Verdict{ .action = .block, .reason = REASON_HONEYPOT };
        }
    }

    return null;
}

/// SEO Safety, after the licence's own allowlist and ahead of the shared
/// blocklist, so a crawler a customer wants is admitted before anything
/// compiled from what other sites saw can refuse it.
///
/// Never evaluated for a static asset: a crawler admitted to fetch the page
/// does not need re-identifying to fetch the stylesheet.
fn botActionVerdict(action: []const u8, allow_code: []const u8, log_code: []const u8, challenge_code: []const u8, block_code: []const u8) Verdict {
    if (std.ascii.eqlIgnoreCase(action, "block")) return Verdict{ .action = .block, .reason = block_code };
    if (std.ascii.eqlIgnoreCase(action, "challenge")) return Verdict{ .action = .block, .reason = challenge_code };
    if (std.ascii.eqlIgnoreCase(action, "log")) return Verdict{ .action = .allow, .reason = log_code };
    return Verdict{ .action = .allow, .reason = allow_code };
}

fn botPolicy(policy: Layers, ranges: anytype, facts: Facts, agent: []const u8) ?Verdict {
    if (agent.len == 0) return null;

    if (containsAny(agent, policy.sig_malicious_scanners)) {
        return botActionVerdict(policy.bot_action_malicious_scanners, "malicious_scanner_allow", "malicious_scanner_log", "malicious_scanner_challenge", "malicious_scanner_block");
    }

    const claims_search = containsAny(agent, policy.sig_google_search) or containsAny(agent, policy.sig_search_crawlers);
    if (claims_search) {
        var verified = facts.crawler_verified;
        if (verified == null and ranges.publishedCrawler(facts.ip)) verified = true;
        if (verified == null and ranges.confirmedSpoofer(facts.ip)) verified = false;
        if (verified == null) return Verdict{ .action = .aside, .reason = REASON_SEO_UNVERIFIED };
        if (verified.?) {
            return botActionVerdict(policy.bot_action_search_crawlers, "search_crawler_allow", "search_crawler_log", "search_crawler_challenge", "search_crawler_block");
        }
        return botActionVerdict(policy.bot_action_bad_bots, "bad_bot_allow", "bad_bot_log", "bad_bot_challenge", "bad_bot_block");
    }

    if (containsAny(agent, policy.sig_ai_bots)) {
        return botActionVerdict(policy.bot_action_ai_bots, "ai_bot_allow", "ai_bot_log", "ai_bot_challenge", "ai_bot_block");
    }
    if (containsAny(agent, policy.sig_seo_scanners)) {
        return botActionVerdict(policy.bot_action_seo_scanners, "seo_scanner_allow", "seo_scanner_log", "seo_scanner_challenge", "seo_scanner_block");
    }
    if (containsAny(agent, policy.sig_platform_bots)) {
        return botActionVerdict(policy.bot_action_platform_bots, "platform_bot_allow", "platform_bot_log", "platform_bot_challenge", "platform_bot_block");
    }
    if (containsAny(agent, policy.sig_bad_bots)) {
        return botActionVerdict(policy.bot_action_bad_bots, "bad_bot_allow", "bad_bot_log", "bad_bot_challenge", "bad_bot_block");
    }

    return null;
}

pub fn seo(layers: ?Layers, ranges: anytype, facts: Facts, is_static: bool) ?Verdict {
    const policy = layers orelse return null;
    if (is_static) return null;

    var buffer: [1024]u8 = undefined;
    const agent = lowered(&buffer, facts.user_agent);
    if (policy.bot_policy_explicit) {
        return botPolicy(policy, ranges, facts, agent);
    }

    const claims = containsAny(agent, &CRAWLER_TOKENS);

    // The one answer, from whichever evidence has it.
    //
    // A completed reverse DNS answer wins where the embedder supplied one,
    // because forward-confirmed reverse DNS is live, per-address and cannot be
    // produced without control of the operator's own DNS, while a published
    // range list is a snapshot that can be a day old. The published set answers
    // where nothing else did, which in this runtime is every request.
    //
    // Consulted only for a client wearing a crawler's name. A published range
    // is evidence about a claim, not a general allowlist, and reading it as one
    // would turn an operator's shared range into a way past the fence for
    // anything else inside it.
    var verified = facts.crawler_verified;

    if (verified == null and claims and ranges.publishedCrawler(facts.ip)) verified = true;

    // The operator's own published range is read first, so an address in both is
    // the operator's. A confirmed spoofer is not a new kind of evidence: it is
    // the same forward-confirmed reverse DNS answer, taken by the half of the
    // arrangement that owns a resolver and published for the half that does not.
    if (verified == null and claims and ranges.confirmedSpoofer(facts.ip)) verified = false;

    if (policy.seo_enabled) {
        if (verified) |answer| {
            if (answer) return Verdict{ .action = .allow, .reason = REASON_SEO_SAFETY };
        }

        if (containsAny(agent, &SOCIAL_PREVIEW_TOKENS)) {
            return Verdict{ .action = .allow, .reason = REASON_SEO_SAFETY };
        }

        return null;
    }

    if (!claims) return null;

    // Nothing answered. Verification was not supplied and no published range
    // covers this address, and neither of those is a negative: refusing here
    // would be refusing because a lookup has not answered or a set was missing,
    // which this family does not do.
    const answered = verified orelse
        return Verdict{ .action = .aside, .reason = REASON_SEO_UNVERIFIED };

    // A verified crawler is refused softly: it is the crawler it says it is and
    // the customer has switched search access off. One wearing a name that is
    // not its own is refused hard, and only a resolver reaches that, whether the
    // embedder supplied the answer or the platform published one: a miss against
    // a published set left this null above, because the copy in hand can be a
    // day behind its publisher.
    return Verdict{
        .action = .block,
        .reason = if (answered) REASON_SEO_DISABLED_CRAWLER else REASON_FAKE_CRAWLER,
    };
}

/// The geo fence, between the shared address list and the shared range list,
/// which is where the thin-wire agents put it.
///
/// A refusal is soft. Being in the wrong country is a policy outcome rather
/// than evidence of anything, and `geo_soft` is not on the platform's auto-ban
/// list, so a fenced visitor never reaches the shared blocklist.
pub fn geo(layers: ?Layers, facts: Facts, is_static: bool) ?Verdict {
    const policy = layers orelse return null;
    if (is_static or policy.geo_countries.len == 0) return null;

    var buffer: [8]u8 = undefined;
    const raw = std.mem.trim(u8, facts.country orelse "", " \t");

    // The thin wire refuses an unresolved country under an allowlist. This
    // agent does not, on either mode: a country that did not resolve is a
    // lookup that did not answer, and refusing on it would make a CDN that
    // strips a header into an outage. The condition is recorded under the same
    // code the thin wire records it under.
    if (raw.len == 0 or raw.len > buffer.len) {
        return Verdict{ .action = .aside, .reason = REASON_GEO_UNDETERMINED };
    }

    for (raw, 0..) |c, at| buffer[at] = std.ascii.toUpper(c);
    const country = buffer[0..raw.len];

    if (std.mem.eql(u8, country, "XX")) {
        return Verdict{ .action = .aside, .reason = REASON_GEO_UNDETERMINED };
    }

    var listed = false;

    for (policy.geo_countries) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t");
        if (trimmed.len == country.len and std.ascii.eqlIgnoreCase(trimmed, country)) {
            listed = true;
            break;
        }
    }

    const refused = if (std.ascii.eqlIgnoreCase(policy.geo_mode, "whitelist")) !listed else listed;

    return if (refused) Verdict{ .action = .block, .reason = REASON_GEO_SOFT } else null;
}

/// The VPN and proxy shield, after the shared lists and ahead of the customer's
/// own rules.
///
/// A match blocks. The Node agent challenges instead, which predates this file
/// and is documented as a divergence; a challenge is a control-plane round trip
/// on the request path, and this family may not put one there.
pub fn vpn(layers: ?Layers, ranges: anytype, facts: Facts, is_static: bool) ?Verdict {
    const policy = layers orelse return null;
    if (is_static or !policy.vpn_enabled) return null;

    // Nothing configured and nothing published. The shield has no evidence of
    // any kind, which is not the same as evidence that came back empty.
    if (policy.proxy_domains.len == 0 and !ranges.usable()) return null;

    const raw = facts.rdns orelse "";

    if (raw.len != 0) {
        var buffer: [256]u8 = undefined;
        const name = lowered(&buffer, raw);

        for (policy.proxy_domains) |domain| {
            var entry_buffer: [256]u8 = undefined;
            const entry = lowered(&entry_buffer, std.mem.trim(u8, domain, " \t"));

            if (entry.len != 0 and std.mem.indexOf(u8, name, entry) != null) {
                return Verdict{ .action = .block, .reason = REASON_VPN_PROXY };
            }
        }
    }

    // The published prefixes, which are the shield's other evidence and the only
    // one this runtime can read for itself. Refused under the same reason code
    // as a proxy name, because a customer reading their event log is being told
    // their shield refused a visitor and not which piece of evidence got there
    // first.
    if (ranges.publishedProvider(facts.ip)) {
        return Verdict{ .action = .block, .reason = REASON_VPN_PROXY };
    }

    // No reverse DNS name and no published range covering the address. A miss
    // against a published set is silence rather than a clean bill, so the shield
    // records that it could not answer.
    if (raw.len == 0) return Verdict{ .action = .aside, .reason = REASON_VPN_UNRESOLVED };

    return null;
}

/// Whether a reverse DNS name resolves under one of the published crawler
/// hosts. Exposed for an embedder that has a resolver this runtime does not.
pub fn isVerifiedCrawlerName(rdns: []const u8) bool {
    var buffer: [256]u8 = undefined;
    const name = lowered(&buffer, std.mem.trim(u8, rdns, " \t."));

    for (SEO_HOSTS) |host| {
        if (std.mem.eql(u8, name, host)) return true;
        if (name.len > host.len + 1 and
            name[name.len - host.len - 1] == '.' and
            std.mem.eql(u8, name[name.len - host.len ..], host)) return true;
    }

    return false;
}

/// Whether a user agent wears one of the crawler names, which is what makes
/// verification worth paying for at all.
pub fn claimsCrawlerName(user_agent: []const u8) bool {
    var buffer: [1024]u8 = undefined;

    return containsAny(lowered(&buffer, user_agent), &CRAWLER_TOKENS);
}

/// Which crawler name a user agent wears, or null.
///
/// The token rather than the whole user agent string, because that is all the
/// platform needs in order to know which check to run, and it is the only part
/// of a visitor-controlled header worth carrying off this process at all. The
/// answer borrows from CRAWLER_TOKENS, which outlives every request, so the
/// caller owns nothing.
pub fn crawlerClaim(user_agent: []const u8) ?[]const u8 {
    var buffer: [1024]u8 = undefined;
    const agent = lowered(&buffer, user_agent);

    for (CRAWLER_TOKENS) |token| {
        if (std.mem.indexOf(u8, agent, token) != null) return token;
    }

    return null;
}

/// The country a fronting CDN reported, or null.
///
/// Generic over the header slice so this file does not have to redeclare the
/// header type main.zig already owns. Two structurally identical declarations
/// would be two distinct types to the compiler, and the conversion between them
/// would be an allocation on the decision path.
pub fn countryFromHeaders(headers: anytype, out: *[2]u8) ?[]const u8 {
    for (COUNTRY_HEADERS) |wanted| {
        for (headers) |header| {
            if (!std.ascii.eqlIgnoreCase(header.name, wanted)) continue;

            const value = std.mem.trim(u8, header.value, " \t");
            if (value.len < 2) continue;

            out[0] = std.ascii.toUpper(value[0]);
            out[1] = std.ascii.toUpper(value[1]);

            // XX is what the platform answers when it has no record, so it is
            // not a country and must not be compared against a fence.
            if (std.mem.eql(u8, out[0..2], "XX")) continue;

            return out[0..2];
        }
    }

    return null;
}

/// What an operator should do about a layer that keeps standing aside.
pub fn standAsideAdvice(reason: []const u8) []const u8 {
    if (std.mem.eql(u8, reason, REASON_GEO_UNDETERMINED)) {
        return "relintio: the visitor country could not be determined, so geo rules did not apply to this request. Put the agent behind a CDN that sets a country header (cf-ipcountry, x-country-code, x-vercel-ip-country), or check that the agent can reach the geo lookup endpoint. Decisions taken while the country is unknown are recorded as `geo_undetermined`.";
    }

    if (std.mem.eql(u8, reason, REASON_VPN_UNRESOLVED)) {
        return "relintio: the VPN and proxy shield is on, and this runtime has no reverse DNS resolver, so the shield stands aside on every request. Zig ships no PTR lookup. Supply the visitor's reverse DNS name through `checkRequestWithFacts`, or enforce the shield on a runtime that resolves it. Decisions taken while it is unresolved are recorded as `vpn_unresolved`.";
    }

    if (std.mem.eql(u8, reason, REASON_SEO_UNVERIFIED)) {
        return "relintio: SEO Safety is off and a client claiming to be a crawler could not be verified, so it was allowed rather than refused. This runtime has no reverse DNS resolver, so supply the verification through `checkRequestWithFacts` or enforce this layer elsewhere. Decisions taken while it is unverified are recorded as `seo_unverified`.";
    }

    return "relintio: a protection layer stood aside on this request.";
}
