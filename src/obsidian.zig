const std = @import("std");
const layers = @import("layers.zig");

/// The Obsidian output layer: the half of the protection that shapes a response
/// rather than deciding about a request.
///
/// It can neither block nor delay anything. It runs after a request has been
/// allowed, on a body that already exists.
///
/// WHAT THIS RUNTIME CAN DO, STATED RATHER THAN ASSUMED. This agent is a
/// library, not a middleware: the embedder owns the socket, builds the response
/// and writes the body, and nothing here ever sees one. So the capability is
/// `none` and the injection is published for the embedder to apply, along with
/// the headers the policy asks for. That is the honest answer, and it is the
/// point of reporting a capability at all: accepting the policy and silently
/// producing no protection is the failure this whole family exists to remove.
///
/// `injectInto` is provided so that an embedder that does hold a body does not
/// have to reimplement the insertion rule and end up disagreeing with the eight
/// runtimes that apply it themselves.
pub const CAPABILITY_BODY = "body";
pub const CAPABILITY_HEADERS = "headers";
pub const CAPABILITY_NONE = "none";

/// This agent hands the injection to the embedder rather than applying it.
pub const CAPABILITY = CAPABILITY_NONE;

/// Bounds what an embedder should buffer before injecting. A larger response
/// goes out untouched: this layer protects a rendered page, and a
/// multi-megabyte download is not one.
pub const BODY_LIMIT: usize = 2 * 1024 * 1024;

/// The response headers the policy asks for, as name and value pairs.
pub const SECURITY_HEADERS = [_][2][]const u8{
    .{ "X-Content-Type-Options", "nosniff" },
    .{ "X-Frame-Options", "SAMEORIGIN" },
    .{ "X-XSS-Protection", "1; mode=block" },
};

/// Whether the policy asks for the security headers at all.
pub fn wantsHeaders(policy: ?layers.Layers) bool {
    const active = policy orelse return false;

    return active.obsidian_active and active.obsidian_headers;
}

/// Whether a camouflage token is a class name and nothing else, so a malformed
/// policy cannot put anything but a class name into a script tag.
fn safeToken(token: []const u8) bool {
    if (token.len == 0 or token.len > 32) return false;
    if (!std.ascii.isAlphabetic(token[0])) return false;

    for (token[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return false;
    }

    return true;
}

/// The markup this policy asks to be appended to a page.
///
/// Caller owns the returned slice. Empty when there is nothing to inject, and
/// an empty injection is never worth writing into a response.
pub fn injection(allocator: std.mem.Allocator, policy: ?layers.Layers) ![]u8 {
    const active = policy orelse return allocator.alloc(u8, 0);
    if (!active.obsidian_active) return allocator.alloc(u8, 0);

    var out = std.ArrayList(u8).init(allocator);
    errdefer out.deinit();

    // The invisible trap link. Its path is this licence's own and arrives in
    // the policy, so nothing is planted until a policy carrying one has synced.
    if (active.honeypot_plant_path.len != 0) {
        try out.appendSlice("<a href=\"");
        try appendEscaped(&out, active.honeypot_plant_path);
        try out.appendSlice("\" style=\"position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none\" tabindex=\"-1\" aria-hidden=\"true\">&nbsp;</a>");
    }

    var js = std.ArrayList(u8).init(allocator);
    defer js.deinit();

    if (active.guard_rightclick) {
        try js.appendSlice("document.addEventListener('contextmenu',function(e){e.preventDefault();});");
    }

    if (active.guard_devtools) {
        try js.appendSlice("document.onkeydown=function(e){if(e.keyCode==123||(e.ctrlKey&&e.shiftKey&&e.keyCode=='I'.charCodeAt(0))||(e.ctrlKey&&e.shiftKey&&e.keyCode=='J'.charCodeAt(0))||(e.ctrlKey&&e.keyCode=='U'.charCodeAt(0)))return false;};");
    }

    if (active.guard_copy) {
        try js.appendSlice("document.addEventListener('copy',function(e){try{var t=(e.clipboardData||window.clipboardData);if(!t)return;var s=window.getSelection?String(window.getSelection()):'';if(!s)return;t.setData('text/plain',s+'\\n\\n[Protected by Relintio]');e.preventDefault();}catch(_e){}});");
    }

    const aggressive = std.ascii.eqlIgnoreCase(active.obsidian_mode, "aggressive");

    if (active.obsidian_text and aggressive) {
        try js.appendSlice("(function(){function s(n){if(n.nodeType===3){n.nodeValue=n.nodeValue.split('').join('\\u200C');}else if(n.nodeType===1&&n.tagName!=='SCRIPT'&&n.tagName!=='STYLE'){for(var i=0;i<n.childNodes.length;i++){s(n.childNodes[i]);}}}window.addEventListener('load',function(){try{s(document.body);}catch(_e){}},{once:true});})();");
    }

    // Without tokens there is nothing to spray, so the layer is left out rather
    // than run with names taken from a package anyone can read.
    if (active.obsidian_css) {
        var tokens = std.ArrayList(u8).init(allocator);
        defer tokens.deinit();

        var count: usize = 0;
        try tokens.append('[');

        for (active.camouflage_tokens) |token| {
            if (!safeToken(token)) continue;
            if (count != 0) try tokens.append(',');
            try tokens.append('"');
            try tokens.appendSlice(token);
            try tokens.append('"');
            count += 1;
        }

        try tokens.append(']');

        if (count != 0) {
            if (aggressive) {
                try js.appendSlice("(function(){function run(){try{var n=");
                try js.appendSlice(tokens.items);
                try js.appendSlice(";var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}window.addEventListener('load',function(){setTimeout(run,50);},{once:true});})();");
            } else {
                try js.appendSlice("(function(){function run(){try{var roots=['#app','#__next','[data-reactroot]'];for(var i=0;i<roots.length;i++){if(document.querySelector(roots[i]))return;}var n=");
                try js.appendSlice(tokens.items);
                try js.appendSlice(";var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}if('requestIdleCallback' in window){requestIdleCallback(run,{timeout:1200});}else{window.addEventListener('load',function(){setTimeout(run,250);});}})();");
            }
        }
    }

    if (js.items.len != 0) {
        try out.appendSlice("<script id=\"relintio-obsidian\">(function(){try{");
        try out.appendSlice(js.items);
        try out.appendSlice("}catch(_e){}})();</script>");
    }

    return out.toOwnedSlice();
}

/// Append the injection to an HTML body, as every other runtime on the fleet
/// does it.
///
/// Caller owns the result. Returns a copy of the body untouched for anything
/// that is not HTML, for a body over the ceiling, and for an empty injection.
/// The insertion point is the last `</body>`; a body without one gets the
/// injection appended.
pub fn injectInto(
    allocator: std.mem.Allocator,
    body: []const u8,
    content_type: []const u8,
    payload: []const u8,
) ![]u8 {
    if (payload.len == 0 or body.len == 0 or body.len > BODY_LIMIT) {
        return allocator.dupe(u8, body);
    }

    if (!containsIgnoreCase(content_type, "text/html")) return allocator.dupe(u8, body);

    const at = lastIndexIgnoreCase(body, "</body>") orelse {
        var appended = try allocator.alloc(u8, body.len + payload.len);
        @memcpy(appended[0..body.len], body);
        @memcpy(appended[body.len..], payload);
        return appended;
    };

    var shaped = try allocator.alloc(u8, body.len + payload.len);
    @memcpy(shaped[0..at], body[0..at]);
    @memcpy(shaped[at .. at + payload.len], payload);
    @memcpy(shaped[at + payload.len ..], body[at..]);

    return shaped;
}

fn appendEscaped(out: *std.ArrayList(u8), value: []const u8) !void {
    for (value) |c| {
        switch (c) {
            '&' => try out.appendSlice("&amp;"),
            '"' => try out.appendSlice("&quot;"),
            '<' => try out.appendSlice("&lt;"),
            '>' => try out.appendSlice("&gt;"),
            else => try out.append(c),
        }
    }
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;

    var at: usize = 0;
    while (at + needle.len <= haystack.len) : (at += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[at .. at + needle.len], needle)) return true;
    }

    return false;
}

fn lastIndexIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len > haystack.len) return null;

    var at: usize = haystack.len - needle.len + 1;
    while (at > 0) {
        at -= 1;
        if (std.ascii.eqlIgnoreCase(haystack[at .. at + needle.len], needle)) return at;
    }

    return null;
}
