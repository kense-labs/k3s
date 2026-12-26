// Infrastructure: Pure-K State-Machine Kubernetes YAML-to-JSON Converter & Multi-Doc Splitter
// Powers `<data-dir>/server/manifests/*.yaml`, `helm.cattle.io/v1`, and `application/apply-patch+yaml`.

namespace yaml_parser;

import std;
import json;

const MAX_YAML_ANCHORS: i64 = 128;
const MAX_YAML_ALIAS_EXPAND: i64 = 262144;

struct YamlLine {
    indent: i64 = 0,
    start: i64 = 0,
    end: i64 = 0,
    blank: bool = false,
}

struct YamlAnchors {
    names: u8[..63][128] = [""; 128],
    starts: i64[128] = [0; 128],
    ends: i64[128] = [0; 128],
    count: i64 = 0,
    expanded: i64 = 0,
    buf: u8[>..] = [],
}

root struct YamlScratch {
    keys: u8[..127][>..] = [],
    vals: u8[>..] = [],
    vs: i64[>..] = [],
    ve: i64[>..] = [],
    merged: bool[>..] = [],
    alive: bool[>..] = [],
}

fn anchor_set(tbl: YamlAnchors&, name: const u8[:], val_json: const u8[:]) -> bool {
    if name.len == 0 || name.len > 63 { return false; }
    for i in tbl.count {
        if tbl.names[i][..] == name {
            let st = tbl.buf.len;
            tbl.buf.append(val_json);
            tbl.starts[i] = st;
            tbl.ends[i] = tbl.buf.len;
            return true;
        }
    }
    if tbl.count >= MAX_YAML_ANCHORS { return false; }
    let st = tbl.buf.len;
    tbl.buf.append(val_json);
    var nm: u8[..63] = "";
    for k in name.len { nm.push(name[k]); }
    let idx = tbl.count;
    tbl.names[idx] = nm;
    tbl.starts[idx] = st;
    tbl.ends[idx] = tbl.buf.len;
    tbl.count += 1;
    return true;
}

fn anchor_get(tbl: YamlAnchors&, name: const u8[:], out: u8[>..]&) -> bool {
    if name.len == 0 || name.len > 63 { return false; }
    for i in tbl.count {
        if tbl.names[i][..] == name {
            let vlen = tbl.ends[i] - tbl.starts[i];
            if vlen < 0 || tbl.expanded + vlen > MAX_YAML_ALIAS_EXPAND { return false; }
            tbl.expanded += vlen;
            out.append(tbl.buf[tbl.starts[i]..tbl.ends[i]]);
            return true;
        }
    }
    return false;
}

fn is_anchor_char(c: u8) -> bool {
    return c > ' ' && c != ',' && c != '[' && c != ']' && c != '{' && c != '}' && c != ':';
}

fn split_anchor_prefix(s: const u8[:], anc_out: u8[..63]&, rest_start_out: i64&) -> bool {
    anc_out = "";
    rest_start_out = 0;
    var a: i64 = 0;
    while a < s.len && (s[a] == ' ' || s[a] == '\t') { a += 1; }
    if a + 2 > s.len || s[a] != '&' { return false; }
    var p = a + 1;
    while p < s.len && is_anchor_char(s[p]) { p += 1; }
    let alen = p - (a + 1);
    if alen <= 0 || alen > 63 { return false; }
    if p < s.len && s[p] != ' ' && s[p] != '\t' { return false; }
    for k in alen { anc_out.push(s[a + 1 + k]); }
    while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
    rest_start_out = p;
    return true;
}

fn parse_block_header(raw_v: const u8[:], folded_out: bool&, chomp_out: i32&, exp_ind_out: i64&) -> bool {
    let v = trim(raw_v);
    if v.len == 0 { return false; }
    if v[0] != '|' && v[0] != '>' { return false; }
    folded_out = (v[0] == '>');
    chomp_out = 0; // 0=clip, 1=strip (-), 2=keep (+)
    exp_ind_out = 0;
    var p: i64 = 1;
    while p < v.len {
        let c = v[p];
        if c == '-' && chomp_out == 0 { chomp_out = 1; }
        else if c == '+' && chomp_out == 0 { chomp_out = 2; }
        else if c >= '1' && c <= '9' && exp_ind_out == 0 { exp_ind_out = (c - '0') as i64; }
        else { return false; }
        p += 1;
    }
    return true;
}

fn strip_comment(line: const u8[:]) -> const u8[:] {
    var in_sq = false;
    var in_dq = false;
    var esc = false;
    var i: i64 = 0;
    while i < line.len {
        let c = line[i];
        if esc { esc = false; i += 1; continue; }
        if in_dq && c == '\\' { esc = true; i += 1; continue; }
        if c == '\'' && !in_dq { in_sq = !in_sq; }
        else if c == '"' && !in_sq { in_dq = !in_dq; }
        else if c == '#' && !in_sq && !in_dq && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t') {
            return trim(line[..i]);
        }
        i += 1;
    }
    return trim(line);
}

fn line_starts_block_scalar(clean: const u8[:], ind: i64, blk_ind_out: i64&) -> bool {
    var folded = false; var chomp: i32 = 0; var exp_ind: i64 = 0;
    if starts_with(clean, "- ") {
        let rest = trim(clean[2..]);
        var anc: u8[..63] = ""; var rs: i64 = 0;
        let target: const u8[:] = if split_anchor_prefix(rest, anc, rs) { trim(rest[rs..]) } else { rest };
        if parse_block_header(target, folded, chomp, exp_ind) {
            blk_ind_out = ind;
            return true;
        }
        let col = find_colon(rest);
        if col > 0 {
            let rv = trim(rest[col + 1..]);
            var a2: u8[..63] = ""; var rs2: i64 = 0;
            let t2: const u8[:] = if split_anchor_prefix(rv, a2, rs2) { trim(rv[rs2..]) } else { rv };
            if parse_block_header(t2, folded, chomp, exp_ind) {
                blk_ind_out = ind + 2;
                return true;
            }
        }
        return false;
    }
    let col = find_colon(clean);
    if col > 0 {
        let rv = trim(clean[col + 1..]);
        var anc: u8[..63] = ""; var rs: i64 = 0;
        let target: const u8[:] = if split_anchor_prefix(rv, anc, rs) { trim(rv[rs..]) } else { rv };
        if parse_block_header(target, folded, chomp, exp_ind) {
            blk_ind_out = ind;
            return true;
        }
    }
    return false;
}

// State-machine multi-document splitter: ignores `---` / `...` inside indented block scalars.
fn split_yaml_docs(raw: const u8[:], starts: i64[>..]&, ends: i64[>..]&) {
    starts.clear(); ends.clear();
    var doc_start: i64 = 0;
    var pos: i64 = 0;
    var blk_parent_ind: i64 = -1;
    while pos < raw.len {
        let line_start = pos;
        while pos < raw.len && raw[pos] != '\n' { pos += 1; }
        let line_end = if pos > line_start && raw[pos - 1] == '\r' { pos - 1 } else { pos };
        if pos < raw.len { pos += 1; }
        let raw_line = raw[line_start..line_end];
        var ind: i64 = 0;
        while ind < raw_line.len && raw_line[ind] == ' ' { ind += 1; }
        if blk_parent_ind >= 0 {
            if trim(raw_line).len == 0 || ind > blk_parent_ind {
                continue;
            }
            blk_parent_ind = -1;
        }
        let t = trim(raw_line);
        if ind == 0 && (t == "---" || t == "..." || starts_with(t, "--- ")) {
            if line_start > doc_start && trim(raw[doc_start..line_start]).len > 0 {
                starts.push(doc_start); ends.push(line_start);
            }
            doc_start = pos;
            continue;
        }
        let clean = strip_comment(raw_line);
        if clean.len > 0 {
            var next_blk: i64 = -1;
            if line_starts_block_scalar(clean, ind, next_blk) {
                blk_parent_ind = next_blk;
            }
        }
    }
    if doc_start < raw.len && trim(raw[doc_start..]).len > 0 {
        starts.push(doc_start); ends.push(raw.len);
    }
}

fn find_colon(s: const u8[:]) -> i64 {
    var in_sq = false;
    var in_dq = false;
    var esc = false;
    var depth: i64 = 0;
    for i in s.len {
        let c = s[i];
        if esc { esc = false; continue; }
        if in_dq && c == '\\' { esc = true; continue; }
        if c == '\'' && !in_dq { in_sq = !in_sq; continue; }
        if c == '"' && !in_sq { in_dq = !in_dq; continue; }
        if !in_sq && !in_dq {
            if c == '{' || c == '[' { depth += 1; }
            else if (c == '}' || c == ']') && depth > 0 { depth -= 1; }
            else if c == ':' && depth == 0 && (i + 1 == s.len || s[i + 1] == ' ' || s[i + 1] == '\t') {
                return i;
            }
        }
    }
    return -1;
}

fn is_yaml_int(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    var i: i64 = 0;
    if s[0] == '-' {
        if s.len == 1 { return false; }
        i = 1;
    }
    if s.len - i > 1 && s[i] == '0' { return false; }
    while i < s.len {
        if s[i] < '0' || s[i] > '9' { return false; }
        i += 1;
    }
    return true;
}

fn is_yaml_float(s: const u8[:]) -> bool {
    if s.len < 3 { return false; }
    var i: i64 = 0;
    if s[0] == '-' {
        i = 1;
        if i >= s.len { return false; }
    }
    let int_start = i;
    if s[i] == '0' {
        i += 1;
        if i < s.len && s[i] >= '0' && s[i] <= '9' { return false; }
    } else if s[i] >= '1' && s[i] <= '9' {
        while i < s.len && s[i] >= '0' && s[i] <= '9' { i += 1; }
    } else {
        return false;
    }
    if i == int_start { return false; }
    var has_frac_or_exp = false;
    if i < s.len && s[i] == '.' {
        has_frac_or_exp = true;
        i += 1;
        let frac_start = i;
        while i < s.len && s[i] >= '0' && s[i] <= '9' { i += 1; }
        if i == frac_start { return false; }
    }
    if i < s.len && (s[i] == 'e' || s[i] == 'E') {
        has_frac_or_exp = true;
        i += 1;
        if i < s.len && (s[i] == '+' || s[i] == '-') { i += 1; }
        let exp_start = i;
        while i < s.len && s[i] >= '0' && s[i] <= '9' { i += 1; }
        if i == exp_start { return false; }
    }
    return has_frac_or_exp && i == s.len;
}

fn unquote_single(s: const u8[:], out: u8[>..]&) {
    var i: i64 = 1;
    while i + 1 < s.len {
        if s[i] == '\'' && i + 2 < s.len && s[i + 1] == '\'' {
            out.push('\''); i += 2;
        } else {
            out.push(s[i]); i += 1;
        }
    }
}

fn unquote_double(s: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if s.len < 2 || s[0] != '"' || s[s.len - 1] != '"' { return false; }
    var i: i64 = 1;
    while i + 1 < s.len {
        let c = s[i];
        if c == '"' { return false; }
        if c == '\\' {
            if i + 2 >= s.len { return false; }
            let n = s[i + 1];
            if n == 'n' { out.push('\n'); }
            else if n == 'r' { out.push('\r'); }
            else if n == 't' { out.push('\t'); }
            else if n == '\\' { out.push('\\'); }
            else if n == '"' { out.push('"'); }
            else if n == '/' { out.push('/'); }
            else { out.push(n); }
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    return true;
}

fn decode_key_fixed(raw_key: const u8[:], out: u8[..127]&) {
    out = "";
    let k = trim(raw_key);
    var tmp: u8[>..] = [];
    if k.len >= 2 && k[0] == '"' && k[k.len - 1] == '"' {
        if !unquote_double(k, tmp) { tmp.clear(); tmp.append(k); }
    } else if k.len >= 2 && k[0] == '\'' && k[k.len - 1] == '\'' {
        unquote_single(k, tmp);
    } else {
        tmp.append(k);
    }
    let take = if tmp.len > 127 { 127 } else { tmp.len };
    for i in take { out.push(tmp[i]); }
}

recursive fn serialize_json_val(n: json::Node?, out: u8[>..]&, depth: i32) {
    if !n || depth > 32 { out.append("null"); return; }
    match n.val {
        Null => { out.append("null"); },
        Bool b => { out.append(if b.v { "true" } else { "false" }); },
        Int x => { format(out, x.v); },
        Num f => { format(out, f.v); },
        Str s => { json::format_string(out, s.s); },
        Arr => {
            out.push('[');
            var cur .= n.first;
            var first = true;
            while cur {
                if !first { out.push(','); }
                first = false;
                serialize_json_val(cur, out, depth + 1);
                cur .= cur.next;
            }
            out.push(']');
        },
        Obj => {
            out.push('{');
            var cur .= n.first;
            var first = true;
            while cur {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, cur.key);
                out.push(':');
                serialize_json_val(cur, out, depth + 1);
                cur .= cur.next;
            }
            out.push('}');
        },
    }
}

fn scratch_put(sc: YamlScratch&, base: i64, key: const u8[:], val_json: const u8[:], from_merge: bool) -> bool {
    var i = base;
    while i < sc.keys.len {
        if sc.alive[i] && sc.keys[i][..] == key {
            if from_merge { return true; }
            if sc.merged[i] {
                sc.alive[i] = false;
                break;
            }
            return false;
        }
        i += 1;
    }
    var kb: u8[..127] = "";
    let ktake = if key.len > 127 { 127 } else { key.len };
    for k in ktake { kb.push(key[k]); }
    let st = sc.vals.len;
    sc.vals.append(val_json);
    sc.keys.push(kb);
    sc.vs.push(st);
    sc.ve.push(sc.vals.len);
    sc.merged.push(from_merge);
    sc.alive.push(true);
    return true;
}

fn scratch_merge_json(sc: YamlScratch&, base: i64, merge_val_json: const u8[:]) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(merge_val_json, nodes, buf);
    if perr.len > 0 || !root { return false; }
    match root.val {
        Obj => {
            var f .= root.first;
            while f {
                var fv: u8[>..] = [];
                serialize_json_val(f, fv, 0);
                let _ = scratch_put(sc, base, f.key, fv[..], true);
                f .= f.next;
            }
            return true;
        },
        Arr => {
            var el .= root.first;
            while el {
                match el.val {
                    Obj => {
                        var f .= el.first;
                        while f {
                            var fv: u8[>..] = [];
                            serialize_json_val(f, fv, 0);
                            let _ = scratch_put(sc, base, f.key, fv[..], true);
                            f .= f.next;
                        }
                    },
                    _ => { return false; },
                }
                el .= el.next;
            }
            return true;
        },
        _ => { return false; },
    }
}

fn scratch_flush_and_pop(sc: YamlScratch&, base: i64, vbase: i64, out: u8[>..]&) {
    out.push('{');
    var first = true;
    var i = base;
    while i < sc.keys.len {
        if sc.alive[i] {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, sc.keys[i][..]);
            out.push(':');
            out.append(sc.vals[sc.vs[i]..sc.ve[i]]);
        }
        i += 1;
    }
    out.push('}');
    sc.keys.resize(base, "");
    sc.vs.resize(base, 0);
    sc.ve.resize(base, 0);
    sc.merged.resize(base, false);
    sc.alive.resize(base, false);
    sc.vals.resize(vbase, 0);
}

fn scratch_pop(sc: YamlScratch&, base: i64, vbase: i64) {
    sc.keys.resize(base, "");
    sc.vs.resize(base, 0);
    sc.ve.resize(base, 0);
    sc.merged.resize(base, false);
    sc.alive.resize(base, false);
    sc.vals.resize(vbase, 0);
}

fn emit_quoted_scalar(v: const u8[:], out: u8[>..]&) {
    if v.len >= 2 && v[0] == '"' && v[v.len - 1] == '"' {
        var dq: u8[>..] = [];
        if unquote_double(v, dq) {
            json::format_string(out, dq[..]);
            return;
        }
        json::format_string(out, v);
        return;
    }
    if v.len >= 2 && v[0] == '\'' && v[v.len - 1] == '\'' {
        var tmp: u8[>..] = [];
        unquote_single(v, tmp);
        json::format_string(out, tmp[..]);
        return;
    }
    json::format_string(out, v);
}

recursive fn emit_scalar(raw_val: const u8[:], anchors: YamlAnchors&, sc: YamlScratch&,
                         out: u8[>..]&, depth: i64 = 0) -> bool {
    let v0 = trim(raw_val);
    if depth > 32 { return false; }
    var anc: u8[..63] = "";
    var rs: i64 = 0;
    if split_anchor_prefix(v0, anc, rs) {
        let st = out.len;
        if !emit_scalar(v0[rs..], anchors, sc, out, depth + 1) { return false; }
        return anchor_set(anchors, anc[..], out[st..]);
    }
    let v = v0;
    if v.len == 0 || v == "null" || v == "~" { out.append("null"); return true; }
    if v.len >= 2 && v[0] == '*' {
        return anchor_get(anchors, v[1..], out);
    }
    if v == "true" || v == "false" { out.append(v); return true; }
    if is_yaml_int(v) || is_yaml_float(v) { out.append(v); return true; }
    if (v[0] == '{' && v[v.len - 1] == '}') || (v[0] == '[' && v[v.len - 1] == ']') {
        return emit_flow(v, anchors, sc, out, depth + 1);
    }
    emit_quoted_scalar(v, out);
    return true;
}

recursive fn emit_flow(flow: const u8[:], anchors: YamlAnchors&, sc: YamlScratch&,
                       out: u8[>..]&, depth: i64 = 0) -> bool {
    if depth > 32 { return false; }
    let s = trim(flow);
    if s.len < 2 { json::format_string(out, s); return true; }
    let is_obj = s[0] == '{';
    let inner = trim(s[1..s.len - 1]);
    if !is_obj {
        out.push('[');
        var pos: i64 = 0;
        var first = true;
        while pos < inner.len {
            var in_sq = false; var in_dq = false; var esc = false; var nest: i64 = 0;
            let start = pos;
            while pos < inner.len {
                let c = inner[pos];
                if esc { esc = false; pos += 1; continue; }
                if in_dq && c == '\\' { esc = true; pos += 1; continue; }
                if c == '\'' && !in_dq { in_sq = !in_sq; }
                else if c == '"' && !in_sq { in_dq = !in_dq; }
                else if !in_sq && !in_dq {
                    if c == '{' || c == '[' { nest += 1; }
                    else if (c == '}' || c == ']') && nest > 0 { nest -= 1; }
                    else if c == ',' && nest == 0 { break; }
                }
                pos += 1;
            }
            let item = trim(inner[start..pos]);
            if pos < inner.len && inner[pos] == ',' { pos += 1; }
            if item.len == 0 { continue; }
            if !first { out.push(','); }
            first = false;
            if !emit_scalar(item, anchors, sc, out, depth + 1) { return false; }
        }
        out.push(']');
        return true;
    }
    let base = sc.keys.len;
    let vbase = sc.vals.len;
    var pos: i64 = 0;
    while pos < inner.len {
        var in_sq = false; var in_dq = false; var esc = false; var nest: i64 = 0;
        let start = pos;
        while pos < inner.len {
            let c = inner[pos];
            if esc { esc = false; pos += 1; continue; }
            if in_dq && c == '\\' { esc = true; pos += 1; continue; }
            if c == '\'' && !in_dq { in_sq = !in_sq; }
            else if c == '"' && !in_sq { in_dq = !in_dq; }
            else if !in_sq && !in_dq {
                if c == '{' || c == '[' { nest += 1; }
                else if (c == '}' || c == ']') && nest > 0 { nest -= 1; }
                else if c == ',' && nest == 0 { break; }
            }
            pos += 1;
        }
        let item = trim(inner[start..pos]);
        if pos < inner.len && inner[pos] == ',' { pos += 1; }
        if item.len == 0 { continue; }
        let col = find_colon(item);
        var dk: u8[..127] = "";
        let mark = out.len;
        if col > 0 {
            decode_key_fixed(trim(item[..col]), dk);
            if !emit_scalar(trim(item[col + 1..]), anchors, sc, out, depth + 1) {
                out.resize(mark, 0);
                scratch_pop(sc, base, vbase);
                return false;
            }
        } else {
            decode_key_fixed(item, dk);
            out.append("null");
        }
        let ok = if dk[..] == "<<" {
            scratch_merge_json(sc, base, out[mark..])
        } else {
            scratch_put(sc, base, dk[..], out[mark..], false)
        };
        out.resize(mark, 0);
        if !ok {
            scratch_pop(sc, base, vbase);
            return false;
        }
    }
    scratch_flush_and_pop(sc, base, vbase, out);
    return true;
}

fn collect_block_scalar(src: const u8[:], lines: const YamlLine[:], idx: i64&,
                        parent_indent: i64, folded: bool, chomp: i32, exp_ind: i64,
                        out: u8[>..]&) {
    var text: u8[>..] = [];
    var blk_indent: i64 = if exp_ind > 0 { parent_indent + exp_ind } else { -1 };
    if !folded {
        var trail_blanks: i64 = 0;
        var has_content = false;
        while idx < lines.len {
            let ln = lines[idx];
            if !ln.blank && ln.indent <= parent_indent { break; }
            if !ln.blank && blk_indent >= 0 && ln.indent < blk_indent { break; }
            if ln.blank {
                trail_blanks += 1;
                idx += 1;
                continue;
            }
            if blk_indent < 0 { blk_indent = ln.indent; }
            for _ in trail_blanks { text.push('\n'); }
            trail_blanks = 0;
            let cut = if ln.start + blk_indent <= ln.end { ln.start + blk_indent } else { ln.end };
            text.append(src[cut..ln.end]);
            text.push('\n');
            has_content = true;
            idx += 1;
        }
        if chomp == 1 {
            while text.len > 0 && text[text.len - 1] == '\n' { text.pop(); }
        } else if chomp == 2 {
            for _ in trail_blanks { text.push('\n'); }
        } else if !has_content {
            text.clear();
        }
        json::format_string(out, text[..]);
        return;
    }
    var prev_was_normal = false;
    var prev_was_more = false;
    var blank_run: i64 = 0;
    while idx < lines.len {
        let ln = lines[idx];
        if !ln.blank && ln.indent <= parent_indent { break; }
        if !ln.blank && blk_indent >= 0 && ln.indent < blk_indent { break; }
        if ln.blank {
            blank_run += 1;
            idx += 1;
            continue;
        }
        if blk_indent < 0 { blk_indent = ln.indent; }
        let is_more = ln.indent > blk_indent;
        let cut = if ln.start + blk_indent <= ln.end { ln.start + blk_indent } else { ln.end };
        if !is_more {
            if prev_was_normal {
                if blank_run == 0 { text.push(' '); }
                else { for _ in blank_run { text.push('\n'); } }
            } else if prev_was_more {
                for _ in (blank_run + 1) { text.push('\n'); }
            } else if blank_run > 0 {
                for _ in blank_run { text.push('\n'); }
            }
            text.append(src[cut..ln.end]);
            prev_was_normal = true;
            prev_was_more = false;
            blank_run = 0;
        } else {
            if prev_was_normal || prev_was_more {
                for _ in (blank_run + 1) { text.push('\n'); }
            } else if blank_run > 0 {
                for _ in blank_run { text.push('\n'); }
            }
            text.append(src[cut..ln.end]);
            prev_was_more = true;
            prev_was_normal = false;
            blank_run = 0;
        }
        idx += 1;
    }
    if prev_was_normal || prev_was_more {
        if chomp != 1 { text.push('\n'); }
    }
    if chomp == 2 {
        for _ in blank_run { text.push('\n'); }
    }
    json::format_string(out, text[..]);
}

recursive fn emit_value_after_colon(src: const u8[:], lines: const YamlLine[:], idx: i64&,
                                    parent_indent: i64, vpart_raw: const u8[:],
                                    anchors: YamlAnchors&, sc: YamlScratch&,
                                    depth: i64, out: u8[>..]&) -> bool {
    var anc: u8[..63] = "";
    var rs: i64 = 0;
    let has_anc = split_anchor_prefix(vpart_raw, anc, rs);
    let vpart: const u8[:] = if has_anc { trim(vpart_raw[rs..]) } else { vpart_raw };
    let val_start = out.len;
    var folded = false; var chomp: i32 = 0; var exp_ind: i64 = 0;
    if parse_block_header(vpart, folded, chomp, exp_ind) {
        collect_block_scalar(src, lines, idx, parent_indent, folded, chomp, exp_ind, out);
    } else if vpart.len > 0 {
        if !emit_scalar(vpart, anchors, sc, out, depth + 1) { return false; }
    } else {
        while idx < lines.len && (lines[idx].blank || strip_comment(src[lines[idx].start..lines[idx].end]).len == 0) {
            idx += 1;
        }
        if idx < lines.len && lines[idx].indent > parent_indent {
            if !emit_block(src, lines, idx, parent_indent + 1, anchors, sc, depth + 1, out) { return false; }
        } else if idx < lines.len && lines[idx].indent == parent_indent &&
                  (strip_comment(src[lines[idx].start..lines[idx].end]) == "-" ||
                   starts_with(strip_comment(src[lines[idx].start..lines[idx].end]), "- ")) {
            if !emit_seq(src, lines, idx, parent_indent, anchors, sc, depth + 1, out) { return false; }
        } else {
            out.append("null");
        }
    }
    if has_anc {
        if !anchor_set(anchors, anc[..], out[val_start..]) { return false; }
    }
    return true;
}

recursive fn emit_block(src: const u8[:], lines: const YamlLine[:], idx: i64&, min_indent: i64,
                        anchors: YamlAnchors&, sc: YamlScratch&, depth: i64, out: u8[>..]&) -> bool {
    if depth > 32 { return false; }
    while idx < lines.len && (lines[idx].blank || strip_comment(src[lines[idx].start..lines[idx].end]).len == 0) {
        idx += 1;
    }
    if idx >= lines.len { out.append("null"); return true; }
    let first = strip_comment(src[lines[idx].start..lines[idx].end]);
    let base_ind = lines[idx].indent;
    if base_ind < min_indent { out.append("null"); return true; }
    if first == "-" || starts_with(first, "- ") {
        return emit_seq(src, lines, idx, base_ind, anchors, sc, depth, out);
    }
    if find_colon(first) >= 0 {
        return emit_map(src, lines, idx, base_ind, anchors, sc, depth, out);
    }
    idx += 1;
    return emit_scalar(first, anchors, sc, out, depth + 1);
}

recursive fn emit_seq(src: const u8[:], lines: const YamlLine[:], idx: i64&, seq_indent: i64,
                      anchors: YamlAnchors&, sc: YamlScratch&, depth: i64, out: u8[>..]&) -> bool {
    if depth > 32 { return false; }
    out.push('[');
    var first_el = true;
    while idx < lines.len {
        let ln = lines[idx];
        if ln.blank { idx += 1; continue; }
        let content = strip_comment(src[ln.start..ln.end]);
        if content.len == 0 { idx += 1; continue; }
        if ln.indent != seq_indent { break; }
        if !(content == "-" || starts_with(content, "- ")) { break; }
        if !first_el { out.push(','); }
        first_el = false;
        let rest = if content.len > 2 { trim(content[2..]) } else { "" };
        let item_ind = seq_indent + 2;
        idx += 1;
        if rest.len == 0 {
            if !emit_block(src, lines, idx, seq_indent + 1, anchors, sc, depth + 1, out) { return false; }
        } else {
            var folded = false; var chomp: i32 = 0; var exp_ind: i64 = 0;
            var anc_s: u8[..63] = ""; var rs: i64 = 0;
            let has_anc_s = split_anchor_prefix(rest, anc_s, rs);
            let eff_rest: const u8[:] = if has_anc_s { trim(rest[rs..]) } else { rest };
            if parse_block_header(eff_rest, folded, chomp, exp_ind) {
                let st = out.len;
                collect_block_scalar(src, lines, idx, seq_indent, folded, chomp, exp_ind, out);
                if has_anc_s && !anchor_set(anchors, anc_s[..], out[st..]) { return false; }
                continue;
            }
            if has_anc_s && eff_rest.len == 0 {
                let st = out.len;
                if !emit_block(src, lines, idx, seq_indent + 1, anchors, sc, depth + 1, out) { return false; }
                if !anchor_set(anchors, anc_s[..], out[st..]) { return false; }
                continue;
            }
            let col = find_colon(rest);
            if col >= 0 {
                let base = sc.keys.len;
                let vbase = sc.vals.len;
                var k1: u8[..127] = ""; decode_key_fixed(trim(rest[..col]), k1);
                let m1 = out.len;
                if !emit_value_after_colon(src, lines, idx, item_ind, trim(rest[col + 1..]), anchors, sc, depth, out) {
                    out.resize(m1, 0); scratch_pop(sc, base, vbase); return false;
                }
                let ok1 = if k1[..] == "<<" {
                    scratch_merge_json(sc, base, out[m1..])
                } else {
                    scratch_put(sc, base, k1[..], out[m1..], false)
                };
                out.resize(m1, 0);
                if !ok1 { scratch_pop(sc, base, vbase); return false; }
                while idx < lines.len {
                    let nln = lines[idx];
                    if nln.blank { idx += 1; continue; }
                    let nc = strip_comment(src[nln.start..nln.end]);
                    if nc.len == 0 { idx += 1; continue; }
                    if nln.indent != item_ind { break; }
                    let c2 = find_colon(nc);
                    if c2 < 0 { break; }
                    var k2: u8[..127] = ""; decode_key_fixed(trim(nc[..c2]), k2);
                    let vp2 = trim(nc[c2 + 1..]);
                    idx += 1;
                    let m2 = out.len;
                    if !emit_value_after_colon(src, lines, idx, item_ind, vp2, anchors, sc, depth, out) {
                        out.resize(m2, 0); scratch_pop(sc, base, vbase); return false;
                    }
                    let ok2 = if k2[..] == "<<" {
                        scratch_merge_json(sc, base, out[m2..])
                    } else {
                        scratch_put(sc, base, k2[..], out[m2..], false)
                    };
                    out.resize(m2, 0);
                    if !ok2 { scratch_pop(sc, base, vbase); return false; }
                }
                scratch_flush_and_pop(sc, base, vbase, out);
            } else {
                if !emit_scalar(rest, anchors, sc, out, depth + 1) { return false; }
            }
        }
    }
    out.push(']');
    return true;
}

recursive fn emit_map(src: const u8[:], lines: const YamlLine[:], idx: i64&, map_indent: i64,
                      anchors: YamlAnchors&, sc: YamlScratch&, depth: i64, out: u8[>..]&) -> bool {
    if depth > 32 { return false; }
    let base = sc.keys.len;
    let vbase = sc.vals.len;
    while idx < lines.len {
        let ln = lines[idx];
        if ln.blank { idx += 1; continue; }
        let content = strip_comment(src[ln.start..ln.end]);
        if content.len == 0 { idx += 1; continue; }
        if ln.indent != map_indent { break; }
        let col = find_colon(content);
        if col < 0 { break; }
        var dk: u8[..127] = ""; decode_key_fixed(trim(content[..col]), dk);
        let vpart = trim(content[col + 1..]);
        idx += 1;
        let mark = out.len;
        if !emit_value_after_colon(src, lines, idx, map_indent, vpart, anchors, sc, depth, out) {
            out.resize(mark, 0); scratch_pop(sc, base, vbase); return false;
        }
        let ok = if dk[..] == "<<" {
            scratch_merge_json(sc, base, out[mark..])
        } else {
            scratch_put(sc, base, dk[..], out[mark..], false)
        };
        out.resize(mark, 0);
        if !ok { scratch_pop(sc, base, vbase); return false; }
    }
    scratch_flush_and_pop(sc, base, vbase, out);
    return true;
}

// Convert a single Kubernetes YAML (or JSON) document to JSON.
fn yaml_doc_to_json(doc: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let trimmed = trim(doc);
    if trimmed.len == 0 { return false; }
    if trimmed[0] == '{' || trimmed[0] == '[' {
        out.append(trimmed);
        var jn: json::Node[>..] = []; var jb: u8[>..] = [];
        let _, jerr = json::parse(out[..], jn, jb);
        return jerr.len == 0;
    }
    var lines: YamlLine[>..] = [];
    var pos: i64 = 0;
    var blk_parent_ind: i64 = -1;
    while pos < doc.len {
        let ls = pos;
        while pos < doc.len && doc[pos] != '\n' { pos += 1; }
        let le = if pos > ls && doc[pos - 1] == '\r' { pos - 1 } else { pos };
        if pos < doc.len { pos += 1; }
        let raw_line = doc[ls..le];
        var ind: i64 = 0;
        while ls + ind < le && doc[ls + ind] == ' ' { ind += 1; }
        if blk_parent_ind >= 0 {
            let is_blank = trim(raw_line).len == 0;
            if is_blank || ind > blk_parent_ind {
                lines.push(YamlLine {
                    indent: if is_blank { blk_parent_ind + 1 } else { ind },
                    start: ls, end: le, blank: is_blank,
                });
                continue;
            }
            blk_parent_ind = -1;
        }
        if ls + ind < le && doc[ls + ind] == '\t' && trim(raw_line).len > 0 {
            return false;
        }
        let clean = strip_comment(raw_line);
        if clean.len == 0 { continue; }
        if ind == 0 && (clean == "---" || clean == "...") { continue; }
        lines.push(YamlLine { indent: ind, start: ls, end: le, blank: false });
        var next_blk: i64 = -1;
        if line_starts_block_scalar(clean, ind, next_blk) {
            blk_parent_ind = next_blk;
        }
    }
    if lines.len == 0 { return false; }
    var anchors = YamlAnchors { .. };
    var sc = YamlScratch { .. };
    var idx: i64 = 0;
    if !emit_block(doc, lines[..], idx, 0, anchors, sc, 0, out) { return false; }
    while idx < lines.len && (lines[idx].blank || strip_comment(doc[lines[idx].start..lines[idx].end]).len == 0) {
        idx += 1;
    }
    if idx < lines.len { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let _, perr = json::parse(out[..], nodes, buf);
    return perr.len == 0;
}
