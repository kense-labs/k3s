// Infrastructure: Pure-K Kubernetes YAML-to-JSON Converter & Multi-Doc Splitter
// Powers `<data-dir>/server/manifests/*.yaml` auto-deploy and `helm.cattle.io/v1` manifests.

namespace yaml_parser;

import std;
import json;

struct YamlLine {
    indent: i64 = 0,
    start: i64 = 0,
    end: i64 = 0,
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

// Split a multi-document YAML stream on `---` / `...` document boundaries.
fn split_yaml_docs(raw: const u8[:], starts: i64[>..]&, ends: i64[>..]&) {
    starts.clear(); ends.clear();
    var doc_start: i64 = 0;
    var pos: i64 = 0;
    while pos < raw.len {
        let line_start = pos;
        while pos < raw.len && raw[pos] != '\n' { pos += 1; }
        let line_end = if pos > line_start && raw[pos - 1] == '\r' { pos - 1 } else { pos };
        if pos < raw.len { pos += 1; }
        let t = trim(raw[line_start..line_end]);
        if t == "---" || t == "..." {
            if line_start > doc_start && trim(raw[doc_start..line_start]).len > 0 {
                starts.push(doc_start); ends.push(line_start);
            }
            doc_start = pos;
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
        if c == '"' {
            // Unescaped interior quote (e.g. `"a", "injected": "b"`) — reject as quoted string.
            return false;
        }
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

recursive fn emit_scalar(raw_val: const u8[:], out: u8[>..]&, depth: i64 = 0) {
    let v = trim(raw_val);
    if depth > 32 { out.append("null"); return; }
    if v.len == 0 || v == "null" || v == "~" { out.append("null"); return; }
    if v == "true" || v == "false" { out.append(v); return; }
    if is_yaml_int(v) { out.append(v); return; }
    if v.len >= 2 && v[0] == '"' && v[v.len - 1] == '"' {
        var dq: u8[>..] = [];
        if unquote_double(v, dq) {
            json::format_string(out, dq[..]);
            return;
        }
        // Treat malformed/injection-attempt double quotes as an opaque literal string.
        json::format_string(out, v);
        return;
    }
    if v.len >= 2 && v[0] == '\'' && v[v.len - 1] == '\'' {
        var tmp: u8[>..] = [];
        unquote_single(v, tmp);
        json::format_string(out, tmp[..]);
        return;
    }
    if (v[0] == '{' && v[v.len - 1] == '}') || (v[0] == '[' && v[v.len - 1] == ']') {
        emit_flow(v, out, depth + 1);
        return;
    }
    json::format_string(out, v);
}

recursive fn emit_flow(flow: const u8[:], out: u8[>..]&, depth: i64 = 0) {
    if depth > 32 { out.append("null"); return; }
    let s = trim(flow);
    if s.len < 2 { json::format_string(out, s); return; }
    let is_obj = s[0] == '{';
    out.push(if is_obj { '{' } else { '[' });
    let inner = trim(s[1..s.len - 1]);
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
        if is_obj {
            let col = find_colon(item);
            if col > 0 {
                emit_key(trim(item[..col]), out);
                out.push(':');
                emit_scalar(trim(item[col + 1..]), out, depth + 1);
            } else {
                json::format_string(out, item);
                out.append(":null");
            }
        } else {
            emit_scalar(item, out, depth + 1);
        }
    }
    out.push(if is_obj { '}' } else { ']' });
}

fn emit_key(raw_key: const u8[:], out: u8[>..]&) {
    let k = trim(raw_key);
    if k.len >= 2 && k[0] == '"' && k[k.len - 1] == '"' {
        var dq: u8[>..] = [];
        if unquote_double(k, dq) { json::format_string(out, dq[..]); return; }
        json::format_string(out, k);
        return;
    }
    if k.len >= 2 && k[0] == '\'' && k[k.len - 1] == '\'' {
        var tmp: u8[>..] = [];
        unquote_single(k, tmp);
        json::format_string(out, tmp[..]);
        return;
    }
    json::format_string(out, k);
}

fn collect_block_scalar(src: const u8[:], lines: const YamlLine[:], idx: i64&,
                        parent_indent: i64, strip_trail: bool, out: u8[>..]&) {
    var text: u8[>..] = [];
    var blk_indent: i64 = -1;
    while idx < lines.len {
        let ln = lines[idx];
        if ln.indent <= parent_indent { break; }
        if blk_indent < 0 { blk_indent = ln.indent; }
        let cut = if ln.start + blk_indent <= ln.end { ln.start + blk_indent } else { ln.end };
        text.append(src[cut..ln.end]);
        text.push('\n');
        idx += 1;
    }
    if strip_trail {
        while text.len > 0 && text[text.len - 1] == '\n' { text.pop(); }
    }
    json::format_string(out, text[..]);
}

recursive fn emit_block(src: const u8[:], lines: const YamlLine[:], idx: i64&, min_indent: i64,
              depth: i64, out: u8[>..]&) -> bool {
    if depth > 32 || idx >= lines.len { out.append("null"); return true; }
    let first = strip_comment(src[lines[idx].start..lines[idx].end]);
    let base_ind = lines[idx].indent;
    if base_ind < min_indent { out.append("null"); return true; }
    if first == "-" || starts_with(first, "- ") {
        return emit_seq(src, lines, idx, base_ind, depth, out);
    }
    if find_colon(first) >= 0 {
        return emit_map(src, lines, idx, base_ind, depth, out);
    }
    emit_scalar(first, out);
    idx += 1;
    return true;
}

recursive fn emit_seq(src: const u8[:], lines: const YamlLine[:], idx: i64&, seq_indent: i64,
            depth: i64, out: u8[>..]&) -> bool {
    if depth > 32 { return false; }
    out.push('[');
    var first_el = true;
    while idx < lines.len {
        let ln = lines[idx];
        let content = strip_comment(src[ln.start..ln.end]);
        if content.len == 0 { idx += 1; continue; }
        if ln.indent < seq_indent { break; }
        if ln.indent > seq_indent { break; }
        if !(content == "-" || starts_with(content, "- ")) { break; }
        if !first_el { out.push(','); }
        first_el = false;
        let rest = if content.len > 2 { trim(content[2..]) } else { "" };
        let item_ind = seq_indent + 2;
        idx += 1;
        if rest.len == 0 {
            if !emit_block(src, lines, idx, seq_indent + 1, depth + 1, out) { return false; }
        } else {
            let col = find_colon(rest);
            if col >= 0 {
                // Inline map entry inside sequence: `- name: foo` followed by indented keys
                out.push('{');
                emit_key(trim(rest[..col]), out);
                out.push(':');
                let vpart = trim(rest[col + 1..]);
                if vpart == "|" || vpart == "|-" {
                    collect_block_scalar(src, lines, idx, item_ind, vpart == "|-", out);
                } else if vpart.len > 0 {
                    emit_scalar(vpart, out);
                } else {
                    if idx < lines.len && lines[idx].indent > item_ind {
                        if !emit_block(src, lines, idx, item_ind + 1, depth + 1, out) { return false; }
                    } else if idx < lines.len && lines[idx].indent == item_ind &&
                              (strip_comment(src[lines[idx].start..lines[idx].end]) == "-" ||
                               starts_with(strip_comment(src[lines[idx].start..lines[idx].end]), "- ")) {
                        if !emit_seq(src, lines, idx, item_ind, depth + 1, out) { return false; }
                    } else {
                        out.append("null");
                    }
                }
                while idx < lines.len {
                    let nln = lines[idx];
                    let nc = strip_comment(src[nln.start..nln.end]);
                    if nc.len == 0 { idx += 1; continue; }
                    if nln.indent < item_ind { break; }
                    if nln.indent != item_ind { break; }
                    let c2 = find_colon(nc);
                    if c2 < 0 { break; }
                    out.push(',');
                    emit_key(trim(nc[..c2]), out);
                    out.push(':');
                    let vp2 = trim(nc[c2 + 1..]);
                    idx += 1;
                    if vp2 == "|" || vp2 == "|-" {
                        collect_block_scalar(src, lines, idx, item_ind, vp2 == "|-", out);
                    } else if vp2.len > 0 {
                        emit_scalar(vp2, out);
                    } else if idx < lines.len && lines[idx].indent > item_ind {
                        if !emit_block(src, lines, idx, item_ind + 1, depth + 1, out) { return false; }
                    } else if idx < lines.len && lines[idx].indent == item_ind &&
                              (strip_comment(src[lines[idx].start..lines[idx].end]) == "-" ||
                               starts_with(strip_comment(src[lines[idx].start..lines[idx].end]), "- ")) {
                        if !emit_seq(src, lines, idx, item_ind, depth + 1, out) { return false; }
                    } else {
                        out.append("null");
                    }
                }
                out.push('}');
            } else {
                emit_scalar(rest, out);
            }
        }
    }
    out.push(']');
    return true;
}

recursive fn emit_map(src: const u8[:], lines: const YamlLine[:], idx: i64&, map_indent: i64,
            depth: i64, out: u8[>..]&) -> bool {
    if depth > 32 { return false; }
    out.push('{');
    var first_k = true;
    while idx < lines.len {
        let ln = lines[idx];
        let content = strip_comment(src[ln.start..ln.end]);
        if content.len == 0 { idx += 1; continue; }
        if ln.indent < map_indent { break; }
        if ln.indent > map_indent { break; }
        let col = find_colon(content);
        if col < 0 { break; }
        if !first_k { out.push(','); }
        first_k = false;
        emit_key(trim(content[..col]), out);
        out.push(':');
        let vpart = trim(content[col + 1..]);
        idx += 1;
        if vpart == "|" || vpart == "|-" {
            collect_block_scalar(src, lines, idx, map_indent, vpart == "|-", out);
        } else if vpart.len > 0 {
            emit_scalar(vpart, out);
        } else {
            // Peek next non-empty line
            while idx < lines.len && strip_comment(src[lines[idx].start..lines[idx].end]).len == 0 { idx += 1; }
            if idx < lines.len && lines[idx].indent > map_indent {
                if !emit_block(src, lines, idx, map_indent + 1, depth + 1, out) { return false; }
            } else if idx < lines.len && lines[idx].indent == map_indent &&
                      (strip_comment(src[lines[idx].start..lines[idx].end]) == "-" ||
                       starts_with(strip_comment(src[lines[idx].start..lines[idx].end]), "- ")) {
                if !emit_seq(src, lines, idx, map_indent, depth + 1, out) { return false; }
            } else {
                out.append("null");
            }
        }
    }
    out.push('}');
    return true;
}

// Convert a single Kubernetes YAML (or JSON) document to JSON.
fn yaml_doc_to_json(doc: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let trimmed = trim(doc);
    if trimmed.len == 0 { return false; }
    if trimmed[0] == '{' || trimmed[0] == '[' {
        out.append(trimmed);
        return true;
    }
    var lines: YamlLine[>..] = [];
    var pos: i64 = 0;
    var blk_parent_ind: i64 = -1;
    while pos < doc.len {
        let ls = pos;
        while pos < doc.len && doc[pos] != '\n' { pos += 1; }
        let le = if pos > ls && doc[pos - 1] == '\r' { pos - 1 } else { pos };
        if pos < doc.len { pos += 1; }
        var ind: i64 = 0;
        while ls + ind < le && doc[ls + ind] == ' ' { ind += 1; }
        let raw_line = doc[ls..le];
        if blk_parent_ind >= 0 {
            if trim(raw_line).len == 0 || ind > blk_parent_ind {
                lines.push(YamlLine { indent: if trim(raw_line).len == 0 { blk_parent_ind + 1 } else { ind }, start: ls, end: le });
                continue;
            }
            blk_parent_ind = -1;
        }
        let clean = strip_comment(raw_line);
        if clean.len == 0 { continue; }
        lines.push(YamlLine { indent: ind, start: ls, end: le });
        let col = find_colon(clean);
        if col > 0 {
            let rv = trim(clean[col + 1..]);
            if rv == "|" || rv == "|-" || rv == "|+" || rv == ">" || rv == ">-" || rv == ">+" {
                blk_parent_ind = ind;
            }
        }
    }
    if lines.len == 0 { return false; }
    var idx: i64 = 0;
    if !emit_block(doc, lines[..], idx, 0, 0, out) { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let _, perr = json::parse(out[..], nodes, buf);
    return perr.len == 0;
}
