namespace proto_layout;

struct FieldRow {
    fnum: u32 = 0,
    name: const u8[:] = "",
    kind: i32 = 0,
    sub: i32 = 0,
    rep: bool = false,
    omit: bool = false,
}

fn row_offset(index: i64) -> i64
    ensures valid: (result >= 0) == (index >= 0 && index < 1890)
    ensures bounded: result >= -1 && result <= 15112
    ensures exact: result < 0 || result == index * 8
{
    if index < 0 || index >= 1890 { return -1; }
    return index * 8;
}

fn decode_row(rows: const u8[:], names: const u8[:], index: i64) -> FieldRow {
    let i = row_offset(index);
    if i < 0 || rows.len != 15120 { return FieldRow { .. }; }
    let pos = rows[i+4] + 256 * (rows[i+5] as i64);
    let end = pos + rows[i+6];
    if end > names.len { return FieldRow { .. }; }
    return FieldRow {
        fnum: rows[i],
        name: names[pos..end],
        kind: rows[i+1],
        sub: rows[i+2] + 256 * (rows[i+3] as i32),
        rep: (rows[i+7] & 1) != 0,
        omit: (rows[i+7] & 2) != 0,
    };
}
