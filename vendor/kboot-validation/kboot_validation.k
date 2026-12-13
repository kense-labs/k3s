// KBoot Validation — 100% Pure-K compile-time typed input validation,
// powered by K's typed field decorators and `const for` specialization over `decorated<..., T>` and `fields<T>`.

namespace kboot_validation;

import std;
import json;
import kboot_ddd;

// ---------------------------------------------------------------------------
// Compile-time Field Validation Decorators
// ---------------------------------------------------------------------------

decorator Required() on field;
decorator MinLen(n: i64) on field;
decorator MaxLen(n: i64) on field;
decorator Range(min: i64, max: i64) on field;
decorator Email() on field;
decorator Slug() on field;
decorator Uuid() on field;
decorator AlphaNum() on field;
decorator OneOf(csv: const u8[:]) on field;
decorator PublicUrl() on field;
decorator Sensitive() on field;
decorator JsonName(name: const u8[:]) on field;
decorator JsonIgnore() on field;

// ---------------------------------------------------------------------------
// Tri-State Patch Field (Distinguishes Omitted vs Explicit Null vs Present)
// ---------------------------------------------------------------------------

enum Patch<T> {
    Missing,
    Null,
    Present { value: T },
}

fn patch_is_present<T>(p: const Patch<T>&) -> bool {
    return match p { Present _ => true, _ => false };
}

fn patch_is_null<T>(p: const Patch<T>&) -> bool {
    return match p { Null => true, _ => false };
}

fn patch_is_missing<T>(p: const Patch<T>&) -> bool {
    return match p { Missing => true, _ => false };
}

// ---------------------------------------------------------------------------
// Structured Validation Error Bag (HTTP 422 JSON)
// ---------------------------------------------------------------------------

struct FieldError {
    field: u8[..63] = "",
    rule: u8[..31] = "",
    message: u8[..191] = "",
}

root struct ValidationBag {
    errors: FieldError[>..<] = [],
}

fn bag_add(bag: ValidationBag&, field: const u8[:], rule: const u8[:], message: const u8[:]) {
    bag.errors.push(FieldError {
        field: kboot_ddd::clip(field, 63),
        rule: kboot_ddd::clip(rule, 31),
        message: kboot_ddd::clip(message, 191),
    });
}

fn bag_ok(bag: const ValidationBag&) -> bool {
    return bag.errors.len == 0;
}

fn bag_clear(bag: ValidationBag&) {
    if bag.errors.len > 0 { bag.errors.clear(); }
}

fn bag_format_422_json(bag: const ValidationBag&, out: u8[>..]&) {
    out.append("{\"code\":422,\"message\":\"Validation failed\",\"errors\":[");
    for i in bag.errors.len {
        if i > 0 { out.push(','); }
        let e = bag.errors[i];
        out.append("{\"field\":");
        json::format_string(out, e.field[..]);
        out.append(",\"rule\":");
        json::format_string(out, e.rule[..]);
        out.append(",\"message\":");
        json::format_string(out, e.message[..]);
        out.push('}');
    }
    out.append("]}");
}

// ---------------------------------------------------------------------------
// Standalone Rule Validators (Including SSRF Public URL Guard)
// ---------------------------------------------------------------------------

fn in_csv(val: const u8[:], csv: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos <= csv.len {
        let comma = find(csv[pos..], ",");
        let end = if comma < 0 { csv.len } else { pos + comma };
        if trim(csv[pos..end]) == val { return true; }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn ascii_lower_byte(c: u8) -> u8 {
    return if c >= 'A' && c <= 'Z' { c + 32 } else { c };
}

fn starts_with_fold(s: const u8[:], prefix_lower: const u8[:]) -> bool {
    if s.len < prefix_lower.len { return false; }
    for i in prefix_lower.len {
        if ascii_lower_byte(s[i]) != prefix_lower[i] { return false; }
    }
    return true;
}

fn parse_ipv4_octets(host: const u8[:], octs: i64[4]&) -> bool {
    var pos: i64 = 0;
    var count: i64 = 0;
    while count < 4 {
        if pos >= host.len { return false; }
        let dot = find(host[pos..], ".");
        let end = if dot < 0 { host.len } else { pos + dot };
        if count < 3 && dot < 0 { return false; }
        if count == 3 && dot >= 0 { return false; }
        let seg = host[pos..end];
        if seg.len == 0 || seg.len > 4 { return false; }
        // Reject octal-prefixed IPv4 segments (e.g. 0177.0.0.1)
        if seg.len > 1 && seg[0] == '0' { return false; }
        var val: i64 = 0;
        for c in seg {
            if c < '0' || c > '9' { return false; }
            val = val * 10 + (c - '0');
        }
        if val < 0 || val > 255 { return false; }
        octs[count] = val;
        count += 1;
        pos = end + 1;
    }
    return true;
}

fn looks_like_obfuscated_ip(host: const u8[:]) -> bool {
    // Reject purely numeric or hex-prefixed hostnames (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
    if starts_with(host, "0x") { return true; }
    var all_num_or_dot = true;
    var has_leading_zero = false;
    var at_seg_start = true;
    for i in host.len {
        let c = host[i];
        if c == '.' {
            at_seg_start = true;
            continue;
        }
        if at_seg_start && c == '0' && i + 1 < host.len && host[i + 1] != '.' {
            has_leading_zero = true;
        }
        at_seg_start = false;
        let is_hex_or_digit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == 'x';
        if !is_hex_or_digit {
            all_num_or_dot = false;
            break;
        }
    }
    if all_num_or_dot && has_leading_zero { return true; }
    // Pure integer IPv4 (no dots, all digits)
    var all_digits = true;
    for c in host {
        if c < '0' || c > '9' { all_digits = false; break; }
    }
    return all_digits;
}

// Pure-K 128-entry ASCII bitmask LUT (1 load + 1 bitwise AND per byte, zero C FFI).
// bit0=slug(a-z0-9), bit1=alphanum(a-zA-Z0-9), bit2=email_local_extra(._-+%), bit3=hex(0-9a-fA-F)
let VAL_ASCII_MASK: u8[128] = [
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,4,0,0,0,0,0,4,0,4,4,0,
    11,11,11,11,11,11,11,11,11,11,0,0,0,0,0,0,
    0,10,10,10,10,10,10,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,0,0,0,0,4,
    0,11,11,11,11,11,11,3,3,3,3,3,3,3,3,3,
    3,3,3,3,3,3,3,3,3,3,3,0,0,0,0,0,
];

fn is_valid_email_trimmed(s: const u8[:]) -> bool {
    let n = s.len;
    if n < 3 || n > 254 { return false; }
    var at: i64 = -1;
    var dot_after_at = false;
    var prev_dot = false;
    for i in n {
        let c = s[i];
        if c <= 32 || c >= 127 { return false; }
        if c == '@' {
            if at >= 0 || i == 0 || i == n - 1 || i > 64 || prev_dot { return false; }
            at = i;
            prev_dot = false;
            continue;
        }
        let m = VAL_ASCII_MASK[c as i64];
        if at < 0 {
            if (m & 6) == 0 { return false; }
            if c == '.' {
                if i == 0 || prev_dot { return false; }
                prev_dot = true;
            } else {
                prev_dot = false;
            }
        } else {
            if (m & 2) != 0 {
                prev_dot = false;
            } else if c == '.' {
                if i == at + 1 || i == n - 1 || prev_dot { return false; }
                dot_after_at = true;
                prev_dot = true;
            } else if c == '-' {
                if i == at + 1 || i == n - 1 { return false; }
                prev_dot = false;
            } else {
                return false;
            }
        }
    }
    return at > 0 && dot_after_at && (n - at - 1) <= 253;
}

fn is_valid_slug_trimmed(s: const u8[:]) -> bool {
    let n = s.len;
    if n == 0 || n > 128 { return false; }
    let c0 = s[0];
    let c1 = s[n - 1];
    if c0 >= 128 || c1 >= 128 { return false; }
    if (VAL_ASCII_MASK[c0 as i64] & 1) == 0 || (VAL_ASCII_MASK[c1 as i64] & 1) == 0 { return false; }
    var prev_dash = false;
    for i in n {
        let c = s[i];
        if c >= 128 { return false; }
        if (VAL_ASCII_MASK[c as i64] & 1) != 0 {
            prev_dash = false;
        } else if c == '-' {
            if prev_dash { return false; }
            prev_dash = true;
        } else {
            return false;
        }
    }
    return true;
}

fn is_valid_uuid_trimmed(s: const u8[:]) -> bool {
    if s.len != 36 { return false; }
    for i in 36 {
        let c = s[i];
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if c != '-' { return false; }
        } else {
            if c >= 128 || (VAL_ASCII_MASK[c as i64] & 8) == 0 { return false; }
        }
    }
    return true;
}

fn is_valid_alphanum_trimmed(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for c in s {
        if c >= 128 || (VAL_ASCII_MASK[c as i64] & 2) == 0 { return false; }
    }
    return true;
}

fn is_valid_uuid(s: const u8[:]) -> bool { return is_valid_uuid_trimmed(trim_fast(s)); }
fn is_valid_alphanum(s: const u8[:]) -> bool { return is_valid_alphanum_trimmed(trim_fast(s)); }

fn is_valid_email_fast(s: const u8[:]) -> bool {
    return is_valid_email_trimmed(trim_fast(s));
}

fn is_valid_slug_fast(s: const u8[:]) -> bool {
    return is_valid_slug_trimmed(trim_fast(s));
}

fn trim_fast(s: const u8[:]) -> const u8[:] {
    if s.len == 0 { return s; }
    if s[0] > 32 && s[s.len - 1] > 32 { return s; }
    return trim(s);
}

fn is_safe_public_url_slow(raw_host: const u8[:], needs_norm: bool, has_non_ip_char: bool) -> bool {
    var hbuf: u8[254] = [0; 254];
    var hlen = raw_host.len;
    if needs_norm {
        for i in hlen { hbuf[i] = ascii_lower_byte(raw_host[i]); }
        while hlen > 0 && hbuf[hlen - 1] == '.' { hlen -= 1; }
        if hlen == 0 || hbuf[0] == '.' { return false; }
    }
    let host = if needs_norm { hbuf[..hlen] } else { raw_host };

    if host == "localhost" || ends_with(host, ".localhost") ||
       ends_with(host, ".local") || ends_with(host, ".internal") ||
       ends_with(host, ".home.arpa") {
        return false;
    }
    if has_non_ip_char {
        return find(host, ".") > 0 && find(host, "..") < 0;
    }
    if looks_like_obfuscated_ip(host) { return false; }

    var octs: i64[4] = [0; 4];
    if parse_ipv4_octets(host, octs) {
        let a = octs[0];
        let b = octs[1];
        if a == 0 || a == 10 || a == 127 || a >= 224 { return false; }
        if a == 100 && b >= 64 && b <= 127 { return false; }
        if a == 169 && b == 254 { return false; }
        if a == 172 && b >= 16 && b <= 31 { return false; }
        if a == 192 && b == 168 { return false; }
        if a == 198 && (b == 18 || b == 19) { return false; }
        return true;
    }
    return find(host, ".") > 0 && find(host, "..") < 0;
}

// Hardened Pure-K SSRF URL guard: allows only http(s):// with public DNS/IPv4 hosts.
fn is_safe_public_url_trimmed(s: const u8[:]) -> bool {
    return is_safe_public_url_fallback(s);
}

fn is_safe_public_url_fallback(s: const u8[:]) -> bool {
    let rest = if starts_with_fold(s, "https://") { s[8..] }
               else if starts_with_fold(s, "http://") { s[7..] }
               else { return false; };

    if rest.len == 0 || rest[0] == '[' || rest[0] == '.' { return false; }
    var auth_end: i64 = rest.len;
    var colon: i64 = -1;
    var needs_norm = false;
    var has_non_ip_char = false;
    var has_dot = false;
    var prev_dot = false;

    for i in rest.len {
        let c = rest[i];
        if c == '/' || c == '?' || c == '#' { auth_end = i; break; }
        if c <= 32 || c >= 127 || c == '@' { return false; }
        if colon >= 0 { continue; }
        if c == ':' { colon = i; continue; }
        if c >= 'a' && c <= 'z' {
            if c > 'f' && c != 'x' { has_non_ip_char = true; }
            prev_dot = false;
        } else if c >= '0' && c <= '9' {
            prev_dot = false;
        } else if c == '.' {
            if prev_dot { return false; }
            has_dot = true;
            prev_dot = true;
        } else if c == '-' {
            has_non_ip_char = true;
            prev_dot = false;
        } else if c >= 'A' && c <= 'Z' {
            needs_norm = true;
            let lc = c + 32;
            if lc > 'f' && lc != 'x' { has_non_ip_char = true; }
            prev_dot = false;
        } else {
            return false;
        }
    }
    if auth_end == 0 { return false; }
    let raw_host = if colon < 0 { rest[..auth_end] } else { rest[..colon] };
    if raw_host.len == 0 || raw_host.len > 253 { return false; }
    if raw_host[raw_host.len - 1] == '.' { needs_norm = true; }
    if colon >= 0 {
        let port_s = rest[colon + 1..auth_end];
        let pv, okp = parse_int(port_s, 10);
        if !okp || pv < 1 || pv > 65535 { return false; }
    }
    if !needs_norm && has_non_ip_char && !has_dot { return false; }
    return is_safe_public_url_slow(raw_host, needs_norm, has_non_ip_char);
}

fn is_safe_public_url(raw: const u8[:]) -> bool {
    return is_safe_public_url_trimmed(trim_fast(raw));
}

// ---------------------------------------------------------------------------
// Compile-Time Generic Struct Validation (`validate<T>`) & Safe Redacted Dump
// ---------------------------------------------------------------------------

// Out-of-line cold error reporters keep str(...) builders out of validate<T>'s hot stack frame.
fn err_required(bag: ValidationBag&, name: const u8[:]) { bag_add(bag, name, "required", str(name, " is required")); }
fn err_min_len(bag: ValidationBag&, name: const u8[:], n: i64) { bag_add(bag, name, "min_len", str(name, " must be at least ", n, " characters")); }
fn err_max_len(bag: ValidationBag&, name: const u8[:], n: i64) { bag_add(bag, name, "max_len", str(name, " must be at most ", n, " characters")); }
fn err_range(bag: ValidationBag&, name: const u8[:], mn: i64, mx: i64) { bag_add(bag, name, "range", str(name, " must be between ", mn, " and ", mx)); }
fn err_email(bag: ValidationBag&, name: const u8[:]) { bag_add(bag, name, "email", str(name, " must be a valid email address")); }
fn err_slug(bag: ValidationBag&, name: const u8[:]) { bag_add(bag, name, "slug", str(name, " must be a valid slug")); }
fn err_uuid(bag: ValidationBag&, name: const u8[:]) { bag_add(bag, name, "uuid", str(name, " must be a valid UUID")); }
fn err_alphanum(bag: ValidationBag&, name: const u8[:]) { bag_add(bag, name, "alphanum", str(name, " must be alphanumeric")); }
fn err_one_of(bag: ValidationBag&, name: const u8[:], csv: const u8[:]) { bag_add(bag, name, "one_of", str(name, " must be one of: ", csv)); }
fn err_public_url(bag: ValidationBag&, name: const u8[:]) { bag_add(bag, name, "public_url", str(name, " must be a public http(s) URL")); }

fn validate<T>(input: const T&, bag: ValidationBag&) -> bool {
    let start_errs = bag.errors.len;

    const for <Name, A, M> in decorated<Required, T> {
        let raw = input.A[..];
        if !(raw.len > 0 && (raw[0] > 32 || trim(raw).len > 0)) {
            err_required(bag, Name);
        }
    }
    const for <Name, A, M> in decorated<MinLen, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && v.len < M.n { err_min_len(bag, Name, M.n); }
    }
    const for <Name, A, M> in decorated<MaxLen, T> {
        let v = input.A[..];
        if v.len > M.n { err_max_len(bag, Name, M.n); }
    }
    const for <Name, A, M> in decorated<Range, T> {
        let v: i64 = input.A;
        if v < M.min || v > M.max { err_range(bag, Name, M.min, M.max); }
    }
    const for <Name, A, M> in decorated<Email, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && !is_valid_email_trimmed(v) { err_email(bag, Name); }
    }
    const for <Name, A, M> in decorated<Slug, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && !is_valid_slug_trimmed(v) { err_slug(bag, Name); }
    }
    const for <Name, A, M> in decorated<Uuid, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && !is_valid_uuid_trimmed(v) { err_uuid(bag, Name); }
    }
    const for <Name, A, M> in decorated<AlphaNum, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && !is_valid_alphanum_trimmed(v) { err_alphanum(bag, Name); }
    }
    const for <Name, A, M> in decorated<OneOf, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && !in_csv(v, M.csv) { err_one_of(bag, Name, M.csv); }
    }
    const for <Name, A, M> in decorated<PublicUrl, T> {
        let v = trim_fast(input.A[..]);
        if v.len > 0 && !is_safe_public_url_trimmed(v) { err_public_url(bag, Name); }
    }

    return bag.errors.len == start_errs;
}

// Compile-time helper: returns true if field `fname` of struct T carries `@Sensitive`.
fn is_sensitive_field<T>(fname: const u8[:]) -> bool {
    const for <Name, A, M> in decorated<Sensitive, T> {
        if Name == fname { return true; }
    }
    return false;
}

// Safe debug JSON formatter that automatically redacts every `@Sensitive` field.
fn format_safe_json<T>(input: const T&, out: u8[>..]&) {
    out.push('{');
    var first = true;
    const for <Name, A> in fields<T> {
        if !first { out.push(','); }
        first = false;
        json::format_key(out, Name);
        if is_sensitive_field<T>(Name) {
            json::format_string(out, "[REDACTED]");
        } else {
            var tmp: u8[>..] = [];
            format(tmp, input.A);
            json::format_string(out, tmp[..]);
        }
    }
    out.push('}');
}

// ---------------------------------------------------------------------------
// Zero-Macro Compile-Time Struct <-> JSON Codec (`fields<T>` + `@JsonName`/`@JsonIgnore`/`@Sensitive`)
// ---------------------------------------------------------------------------

fn json_encode_val(out: u8[>..]&, v: i64) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: i32) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: i16) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: i8) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: u64) { format(out, v); }
fn json_encode_val(out: u8[>..]&, v: u32) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: u16) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: u8) { json::format_int(out, v); }
fn json_encode_val(out: u8[>..]&, v: bool) { json::format_bool(out, v); }
fn json_encode_val(out: u8[>..]&, v: f64) { json::format_number(out, v); }
fn json_encode_val(out: u8[>..]&, v: f32) { json::format_number(out, v); }
fn json_encode_val(out: u8[>..]&, v: const u8[:]) { json::format_string(out, v); }

fn json_decode_val(r: json::Reader&, target: i64&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_int(r);
}
fn json_decode_val(r: json::Reader&, target: i32&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_int(r) as! i32;
}
fn json_decode_val(r: json::Reader&, target: u64&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_int(r) as! u64;
}
fn json_decode_val(r: json::Reader&, target: u32&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_int(r) as! u32;
}
fn json_decode_val(r: json::Reader&, target: bool&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_bool(r);
}
fn json_decode_val(r: json::Reader&, target: f64&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_number(r);
}
fn json_decode_val(r: json::Reader&, target: f32&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    target = json::read_number(r) as f32;
}
fn json_decode_val(r: json::Reader&, target: u8[>..]&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    var tmp: u8[>..] = [];
    let s = json::read_string(r, tmp);
    target.clear();
    target.append(s);
}
// Generic overload for ANY fixed-capacity inline string field `u8[..N]` (bounds-safe truncation).
fn json_decode_val<S>(r: json::Reader&, target: S&) {
    if json::peek(r) == 'n' { json::skip(r); return; }
    var tmp: u8[>..] = [];
    let s = json::read_string(r, tmp);
    target.clear();
    let lim = if target.cap > 0 && s.len > target.cap { target.cap } else { s.len };
    target.append(s[..lim]);
}

// Serialize any flat K struct to JSON at compile time (zero per-field key copies).
// Honors `@JsonName("alias")`, omits `@JsonIgnore` and `@Sensitive` fields automatically.
fn to_json<T>(val: T, out: u8[>..]&) {
    out.push('{');
    var count: i64 = 0;
    const for <N, A> in fields<T> {
        var omit = false;
        const for <IN, IA, IM> in decorated<JsonIgnore, T> {
            const if IN == N { omit = true; }
        }
        const for <SN, SA, SM> in decorated<Sensitive, T> {
            const if SN == N { omit = true; }
        }
        if !omit {
            if count > 0 { out.push(','); }
            var key: const u8[:] = N;
            const for <JN, JA, JM> in decorated<JsonName, T> {
                const if JN == N { key = JM.name; }
            }
            json::format_string(out, key);
            out.push(':');
            json_encode_val(out, val.A);
            count += 1;
        }
    }
    out.push('}');
}

// Deserialize a JSON object directly into struct `target` in one streaming pass.
// Matches either exact K field name or `@JsonName` alias; ignores unknown keys.
fn from_json<T>(src: const u8[:], target: T&) -> bool {
    let trimmed = trim(src);
    if trimmed.len == 0 || trimmed[0] != '{' { return false; }
    var r = json::reader(trimmed);
    json::each_member(r) { key =>
        var matched = false;
        const for <N, A> in fields<T> {
            var alias: const u8[:] = N;
            const for <JN, JA, JM> in decorated<JsonName, T> {
                const if JN == N { alias = JM.name; }
            }
            if !matched && (key == N || key == alias) {
                json_decode_val(r, target.A);
                matched = true;
            }
        }
        if !matched { json::skip(r); }
    }
    return r.error.len == 0;
}

// One-step DTO binding + compile-time field validation.
fn bind_validate_json<T>(src: const u8[:], target: T&, bag: ValidationBag&) -> bool {
    if !from_json(src, target) {
        bag_add(bag, "_body", "json", "request body must be a valid JSON object");
        return false;
    }
    return validate(target, bag);
}

// ---------------------------------------------------------------------------
// Compile-Time URL-Encoded Query / Form Struct Binder (`from_urlencoded<T>`)
// ---------------------------------------------------------------------------

fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as i32; }
    return -1;
}

fn form_url_decode(s: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '%' && i + 2 < s.len {
            let hi = hex_nibble(s[i + 1]);
            let lo = hex_nibble(s[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as! u8);
                i += 3;
                continue;
            }
        }
        if s[i] == '+' { out.push(' '); } else { out.push(s[i]); }
        i += 1;
    }
}

fn kv_assign_val(raw: const u8[:], target: i64&) -> bool {
    let v, ok = parse_int(trim(raw), 10);
    if ok { target = v; }
    return ok;
}
fn kv_assign_val(raw: const u8[:], target: i32&) -> bool {
    let v, ok = parse_int(trim(raw), 10);
    if ok { target = v as! i32; }
    return ok;
}
fn kv_assign_val(raw: const u8[:], target: u64&) -> bool {
    let v, ok = parse_int(trim(raw), 10);
    if ok && v >= 0 { target = v as! u64; return true; }
    return false;
}
fn kv_assign_val(raw: const u8[:], target: bool&) -> bool {
    let t = trim(raw);
    if t == "true" || t == "1" || t == "yes" || t == "on" { target = true; return true; }
    if t == "false" || t == "0" || t == "no" || t == "off" { target = false; return true; }
    return false;
}
fn kv_assign_val(raw: const u8[:], target: u8[>..]&) -> bool {
    target.clear();
    target.append(raw);
    return true;
}
fn kv_assign_val<S>(raw: const u8[:], target: S&) -> bool {
    target.clear();
    let lim = if target.cap > 0 && raw.len > target.cap { target.cap } else { raw.len };
    target.append(raw[..lim]);
    return true;
}

// Parse URL query string or `application/x-www-form-urlencoded` body into any flat struct T.
fn from_urlencoded<T>(src: const u8[:], target: T&) -> i64 {
    var matched_total: i64 = 0;
    var pos: i64 = 0;
    while pos < src.len {
        let amp = find(src[pos..], "&");
        let end = if amp < 0 { src.len } else { pos + amp };
        let part = src[pos..end];
        let eq = find(part, "=");
        if eq > 0 {
            var k: u8[>..] = [];
            var v: u8[>..] = [];
            form_url_decode(part[..eq], k);
            form_url_decode(part[eq + 1..], v);
            var hit = false;
            const for <N, A> in fields<T> {
                var alias: const u8[:] = N;
                const for <JN, JA, JM> in decorated<JsonName, T> {
                    const if JN == N { alias = JM.name; }
                }
                if !hit && (k[..] == N || k[..] == alias) {
                    if kv_assign_val(v[..], target.A) { matched_total += 1; }
                    hit = true;
                }
            }
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    return matched_total;
}
