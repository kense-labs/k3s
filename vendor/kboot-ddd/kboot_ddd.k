// KBoot DDD Kernel — Deep Domain-Driven Design primitives for K.
//
// Provides compile-time typed DDD decorators (@BoundedContext, @Aggregate,
// @Entity, @ValueObject, @DomainEventMeta, @CommandHandler, @QueryHandler,
// @EventListener, @Policy, @Invariant), value objects, optimistic-concurrency
// aggregate metadata, domain event envelopes, transactional outbox records,
// composable specifications, CQRS dispatch helpers, and Unit of Work tracking.

namespace kboot_ddd;

import std;
import os;
import json;

// ---------------------------------------------------------------------------
// Compile-time Typed DDD Metadata Decorators
// ---------------------------------------------------------------------------

decorator BoundedContext(name: const u8[:], version: const u8[:]) on struct;
decorator Aggregate(name: const u8[:], context: const u8[:]) on struct;
decorator Entity(name: const u8[:]) on struct;
decorator ValueObject(name: const u8[:]) on struct;
decorator DomainEventMeta(name: const u8[:], version: i64) on struct;
decorator CommandHandler(command: const u8[:]) on fn;
decorator QueryHandler(query: const u8[:]) on fn;
decorator EventListener(event_name: const u8[:]) on fn;
decorator Policy(resource: const u8[:], action: const u8[:]) on fn;
decorator Invariant(rule: const u8[:]) on fn;

// ---------------------------------------------------------------------------
// Bounded Copy & Hex / UUID v4 Utilities
// ---------------------------------------------------------------------------

fn clip(s: const u8[:], cap: i64) -> const u8[:] {
    return if s.len > cap { s[..cap] } else { s };
}

fn now_ms() -> i64 {
    return time_ns() / 1000000;
}

fn now_sec() -> i64 {
    return time_ns() / 1000000000;
}

// Generate an RFC 4122 v4 UUID using OS CSPRNG (random_bytes).
fn uuid_v4(out: u8[>..]&) {
    var raw: u8[16] = [0; 16];
    if !random_bytes(raw[..]) {
        // Fallback seeded from OS entropy + monotonic clock if getentropy unavailable
        let s1 = random_seed() ^ (clock_ns() as! u64);
        let s2 = random_seed() ^ (time_ns() as! u64);
        for i in 8 {
            raw[i] = ((s1 >> ((i * 8) as u64)) & 0xFF) as! u8;
            raw[8 + i] = ((s2 >> ((i * 8) as u64)) & 0xFF) as! u8;
        }
    }
    raw[6] = (raw[6] & 0x0F) | 0x40; // version 4
    raw[8] = (raw[8] & 0x3F) | 0x80; // RFC 4122 variant
    let hex = "0123456789abcdef";
    for i in 16 {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out.push('-');
        }
        out.push(hex[(raw[i] >> 4) as i64]);
        out.push(hex[(raw[i] & 0x0F) as i64]);
    }
}

fn new_id_str(prefix: const u8[:], out: u8[>..]&) {
    if prefix.len > 0 {
        out.append(prefix);
        out.push('_');
    }
    uuid_v4(out);
}

// Fast CSPRNG-seeded 128-bit hex trace ID generator for hot-path request tracing.
// Seeds once from OS CSPRNG (`random_bytes`), then advances via splitmix64 without
// per-request kernel getentropy() syscalls. Security tokens/UUIDs still use `uuid_v4`.
var fast_rng_s0: u64 = 0;
var fast_rng_s1: u64 = 0;
var fast_rng_ready: bool = false;

fn fast_rng_seed() {
    var raw: u8[16] = [0; 16];
    let _ = random_bytes(raw[..]);
    var a: u64 = 0;
    var b: u64 = 0;
    for i in 8 {
        a = (a << 8) | raw[i];
        b = (b << 8) | raw[8 + i];
    }
    fast_rng_s0 = a ^ (clock_ns() as! u64) ^ 0x9e3779b97f4a7c15;
    fast_rng_s1 = b ^ (time_ns() as! u64) ^ 0xbf58476d1ce4e5b9;
    if fast_rng_s0 == 0 { fast_rng_s0 = 0x243f6a8885a308d3; }
    if fast_rng_s1 == 0 { fast_rng_s1 = 0x13198a2e03707344; }
    fast_rng_ready = true;
}

fn fast_rng_next() -> u64 {
    if !fast_rng_ready { fast_rng_seed(); }
    fast_rng_s0 = fast_rng_s0 + 0x9e3779b97f4a7c15;
    var z = fast_rng_s0 ^ fast_rng_s1;
    fast_rng_s1 = rotl(fast_rng_s1, 27) ^ fast_rng_s0;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn fast_trace_id(prefix: const u8[:], out: u8[>..]&) {
    if prefix.len > 0 {
        out.append(prefix);
        out.push('_');
    }
    let v = fast_rng_next();
    let hex = "0123456789abcdef";
    var sh: u64 = 60;
    for _ in 16 {
        out.push(hex[((v >> sh) & 0x0F) as i64]);
        if sh >= 4 { sh -= 4; }
    }
}

// Zero-allocation trace ID directly into a fixed u8[..63] value (for HTTP hot path).
fn fast_trace_id_trc() -> u8[..63] {
    let v = fast_rng_next();
    let hex = "0123456789abcdef";
    var buf: u8[20] = ['t', 'r', 'c', '_', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var sh: u64 = 60;
    for i in 16 {
        buf[4 + i] = hex[((v >> sh) & 0x0F) as i64];
        if sh >= 4 { sh -= 4; }
    }
    return buf[..];
}

// ---------------------------------------------------------------------------
// Domain Errors (Mapped cleanly to HTTP & Problem Details)
// ---------------------------------------------------------------------------

enum ErrorKind {
    None,
    Validation,
    NotFound,
    Unauthorized,
    Forbidden,
    Conflict,
    InvariantViolation,
    Concurrency,
    RateLimited,
    Infrastructure,
}

struct DomainError {
    kind: ErrorKind = ErrorKind.None,
    code: u8[..63] = "",
    message: u8[..255] = "",
    field: u8[..63] = "",
}

fn ok_err() -> DomainError {
    return DomainError { .. };
}

fn is_err(e: DomainError) -> bool {
    return match e.kind {
        None => false,
        _ => true,
    };
}

fn err_validation(field: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Validation,
        code: "validation_error",
        message: clip(msg, 255),
        field: clip(field, 63),
    };
}

fn err_not_found(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.NotFound,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn err_unauthorized(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Unauthorized,
        code: "unauthorized",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_forbidden(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Forbidden,
        code: "forbidden",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_conflict(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Conflict,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn err_invariant(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.InvariantViolation,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn err_concurrency(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Concurrency,
        code: "optimistic_lock_conflict",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_rate_limited(msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.RateLimited,
        code: "rate_limited",
        message: clip(msg, 255),
        field: "",
    };
}

fn err_infra(code: const u8[:], msg: const u8[:]) -> DomainError {
    return DomainError {
        kind: ErrorKind.Infrastructure,
        code: clip(code, 63),
        message: clip(msg, 255),
        field: "",
    };
}

fn error_http_status(e: DomainError) -> i32 {
    return match e.kind {
        None => 200,
        Validation => 422,
        NotFound => 404,
        Unauthorized => 401,
        Forbidden => 403,
        Conflict => 409,
        InvariantViolation => 422,
        Concurrency => 409,
        RateLimited => 429,
        Infrastructure => 500,
    };
}

fn format_error_json(e: DomainError, out: u8[>..]&) {
    out.append("{\"error\":");
    json::format_string(out, e.code[..]);
    out.append(",\"message\":");
    json::format_string(out, e.message[..]);
    if e.field.len > 0 {
        out.append(",\"field\":");
        json::format_string(out, e.field[..]);
    }
    out.append(",\"status\":");
    json::format_int(out, error_http_status(e));
    out.push('}');
}

// ---------------------------------------------------------------------------
// Core Value Objects
// ---------------------------------------------------------------------------

@ValueObject("EntityId")
struct EntityId {
    raw: u8[..63] = "",
}

fn entity_id_new(prefix: const u8[:]) -> EntityId {
    var buf: u8[>..] = [];
    new_id_str(prefix, buf);
    return EntityId { raw: clip(buf[..], 63) };
}

fn entity_id_from(raw: const u8[:]) -> EntityId, bool {
    let trimmed = trim(raw);
    if trimmed.len == 0 || trimmed.len > 63 {
        return EntityId { .. }, false;
    }
    for c in trimmed {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ':';
        if !ok { return EntityId { .. }, false; }
    }
    return EntityId { raw: trimmed }, true;
}

fn entity_id_eq(a: const EntityId&, b: const EntityId&) -> bool {
    return a.raw[..] == b.raw[..];
}

@ValueObject("Email")
struct Email {
    value: u8[..127] = "",
}

fn ascii_lower(c: u8) -> u8 {
    return if c >= 'A' && c <= 'Z' { c + 32 } else { c };
}

fn email_parse(raw: const u8[:]) -> Email, bool {
    let s = trim(raw);
    if s.len < 3 || s.len > 127 { return Email { .. }, false; }
    let at = find(s, "@");
    if at <= 0 || at >= s.len - 2 { return Email { .. }, false; }
    let domain = s[at + 1..];
    if find(domain, "@") >= 0 { return Email { .. }, false; }
    let dot = find(domain, ".");
    if dot <= 0 || dot >= domain.len - 1 { return Email { .. }, false; }
    var norm: u8[>..] = [];
    for c in s {
        if c <= 32 || c >= 127 { return Email { .. }, false; }
        norm.push(ascii_lower(c));
    }
    return Email { value: clip(norm[..], 127) }, true;
}

@ValueObject("Slug")
struct Slug {
    value: u8[..63] = "",
}

fn slug_parse(raw: const u8[:]) -> Slug, bool {
    let s = trim(raw);
    if s.len < 2 || s.len > 63 { return Slug { .. }, false; }
    if s[0] == '-' || s[s.len - 1] == '-' { return Slug { .. }, false; }
    var norm: u8[>..] = [];
    var prev_dash = false;
    for c in s {
        let lc = ascii_lower(c);
        let ok = (lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9') || lc == '-' || lc == '_';
        if !ok { return Slug { .. }, false; }
        if lc == '-' && prev_dash { return Slug { .. }, false; }
        prev_dash = lc == '-';
        norm.push(lc);
    }
    return Slug { value: clip(norm[..], 63) }, true;
}

@ValueObject("Money")
struct Money {
    amount_minor: i64 = 0,
    currency: u8[..7] = "USD",
}

fn money_new(amount_minor: i64, currency: const u8[:]) -> Money, bool {
    if currency.len != 3 { return Money { .. }, false; }
    for c in currency {
        if !(c >= 'A' && c <= 'Z') { return Money { .. }, false; }
    }
    return Money { amount_minor: amount_minor, currency: currency }, true;
}

let I64_MAX_VAL: i64 = 9223372036854775807;
let I64_MIN_VAL: i64 = -9223372036854775807 - 1;

fn money_add(a: const Money&, b: const Money&) -> Money, DomainError {
    if a.currency[..] != b.currency[..] {
        return Money { .. }, err_invariant("currency_mismatch", "cannot add money with different currencies");
    }
    if (b.amount_minor > 0 && a.amount_minor > I64_MAX_VAL - b.amount_minor) ||
       (b.amount_minor < 0 && a.amount_minor < I64_MIN_VAL - b.amount_minor) {
        return Money { .. }, err_invariant("money_overflow", "money addition overflowed i64 minor units");
    }
    return Money { amount_minor: a.amount_minor + b.amount_minor, currency: a.currency }, ok_err();
}

fn money_sub(a: const Money&, b: const Money&) -> Money, DomainError {
    if a.currency[..] != b.currency[..] {
        return Money { .. }, err_invariant("currency_mismatch", "cannot subtract money with different currencies");
    }
    if (b.amount_minor < 0 && a.amount_minor > I64_MAX_VAL + b.amount_minor) ||
       (b.amount_minor > 0 && a.amount_minor < I64_MIN_VAL + b.amount_minor) {
        return Money { .. }, err_invariant("money_overflow", "money subtraction overflowed i64 minor units");
    }
    return Money { amount_minor: a.amount_minor - b.amount_minor, currency: a.currency }, ok_err();
}

@ValueObject("TenantScope")
struct TenantScope {
    org_id: u8[..63] = "",
    workspace_id: u8[..63] = "",
    env: u8[..31] = "prod",
}

// ---------------------------------------------------------------------------
// Aggregate Root Metadata & Optimistic Concurrency Control
// ---------------------------------------------------------------------------

struct AggregateMeta {
    id: u8[..63] = "",
    version: i64 = 0,
    loaded_version: i64 = 0,
    created_at_ms: i64 = 0,
    updated_at_ms: i64 = 0,
    deleted_at_ms: i64 = 0,
}

fn aggregate_create(prefix: const u8[:]) -> AggregateMeta {
    let ts = now_ms();
    let eid = entity_id_new(prefix);
    return AggregateMeta {
        id: eid.raw,
        version: 1,
        loaded_version: 0,
        created_at_ms: ts,
        updated_at_ms: ts,
        deleted_at_ms: 0,
    };
}

fn aggregate_reconstitute(id: const u8[:], version: i64, created_at_ms: i64, updated_at_ms: i64, deleted_at_ms: i64) -> AggregateMeta {
    return AggregateMeta {
        id: clip(id, 63),
        version: version,
        loaded_version: version,
        created_at_ms: created_at_ms,
        updated_at_ms: updated_at_ms,
        deleted_at_ms: deleted_at_ms,
    };
}

fn aggregate_touch(meta: AggregateMeta&) {
    meta.version += 1;
    meta.updated_at_ms = now_ms();
}

fn aggregate_soft_delete(meta: AggregateMeta&) -> DomainError {
    if meta.deleted_at_ms > 0 {
        return err_invariant("already_deleted", "aggregate is already deleted");
    }
    let ts = now_ms();
    meta.deleted_at_ms = ts;
    meta.updated_at_ms = ts;
    meta.version += 1;
    return ok_err();
}

fn aggregate_check_optimistic(meta: const AggregateMeta&, persisted_version: i64) -> DomainError {
    if meta.loaded_version != persisted_version {
        return err_concurrency("aggregate was modified concurrently");
    }
    return ok_err();
}

// Advance loaded_version after a successful CAS persistence write.
fn aggregate_mark_persisted(meta: AggregateMeta&) {
    meta.loaded_version = meta.version;
}

fn aggregate_is_deleted(meta: const AggregateMeta&) -> bool {
    return meta.deleted_at_ms > 0;
}

// ---------------------------------------------------------------------------
// Domain Event Envelope & Transactional Outbox Collector
// ---------------------------------------------------------------------------

struct CorrelationContext {
    trace_id: u8[..63] = "",
    correlation_id: u8[..63] = "",
    causation_id: u8[..63] = "",
    actor_kind: u8[..31] = "system",
    actor_id: u8[..127] = "",
    workspace_id: u8[..63] = "",
}

fn correlation_new(actor_kind: const u8[:], actor_id: const u8[:], workspace_id: const u8[:]) -> CorrelationContext {
    let tid = entity_id_new("trc");
    let cid = entity_id_new("cor");
    return CorrelationContext {
        trace_id: tid.raw,
        correlation_id: cid.raw,
        causation_id: "",
        actor_kind: clip(actor_kind, 31),
        actor_id: clip(actor_id, 127),
        workspace_id: clip(workspace_id, 63),
    };
}

struct DomainEventRecord {
    event_id: u8[..63] = "",
    event_type: u8[..127] = "",
    aggregate_type: u8[..63] = "",
    aggregate_id: u8[..63] = "",
    aggregate_version: i64 = 0,
    correlation_id: u8[..63] = "",
    causation_id: u8[..63] = "",
    occurred_at_ms: i64 = 0,
    payload_offset: i64 = 0,
    payload_len: i64 = 0,
}

// Growable event collector & outbox staging area held by an Aggregate or UnitOfWork.
root struct EventCollector {
    records: DomainEventRecord[>..<] = [],
    payload_arena: u8[>..] = [],
}

fn collector_record(c: EventCollector&, event_type: const u8[:], agg_type: const u8[:],
                    meta: const AggregateMeta&, ctx: const CorrelationContext&,
                    payload_json: const u8[:]) -> u8[..63] {
    let eid = entity_id_new("evt");
    let off = c.payload_arena.len;
    c.payload_arena.append(payload_json);
    let rec = DomainEventRecord {
        event_id: eid.raw,
        event_type: clip(event_type, 127),
        aggregate_type: clip(agg_type, 63),
        aggregate_id: meta.id,
        aggregate_version: meta.version,
        correlation_id: ctx.correlation_id,
        causation_id: ctx.causation_id,
        occurred_at_ms: now_ms(),
        payload_offset: off,
        payload_len: payload_json.len,
    };
    c.records.push(rec);
    return eid.raw;
}

fn collector_payload(c: const EventCollector&, idx: i64) -> const u8[:] {
    let r = c.records[idx];
    return c.payload_arena[r.payload_offset..r.payload_offset + r.payload_len];
}

fn collector_clear(c: EventCollector&) {
    c.records.clear();
    c.payload_arena.clear();
}

fn format_domain_event_json(c: const EventCollector&, idx: i64, out: u8[>..]&) {
    let r = c.records[idx];
    let payload = collector_payload(c, idx);
    out.append("{\"event_id\":");
    json::format_string(out, r.event_id[..]);
    out.append(",\"event_type\":");
    json::format_string(out, r.event_type[..]);
    out.append(",\"aggregate_type\":");
    json::format_string(out, r.aggregate_type[..]);
    out.append(",\"aggregate_id\":");
    json::format_string(out, r.aggregate_id[..]);
    out.append(",\"aggregate_version\":");
    json::format_int(out, r.aggregate_version);
    out.append(",\"correlation_id\":");
    json::format_string(out, r.correlation_id[..]);
    out.append(",\"occurred_at_ms\":");
    json::format_int(out, r.occurred_at_ms);
    out.append(",\"payload\":");
    if payload.len > 0 { out.append(payload); } else { out.append("{}"); }
    out.push('}');
}

// ---------------------------------------------------------------------------
// Specification Pattern
// ---------------------------------------------------------------------------

struct SpecResult {
    satisfied: bool = true,
    reason: u8[..255] = "",
}

fn spec_ok() -> SpecResult {
    return SpecResult { satisfied: true, reason: "" };
}

fn spec_fail(reason: const u8[:]) -> SpecResult {
    return SpecResult { satisfied: false, reason: clip(reason, 255) };
}

fn spec_and(a: SpecResult, b: SpecResult) -> SpecResult {
    if !a.satisfied { return a; }
    if !b.satisfied { return b; }
    return spec_ok();
}

fn spec_or(a: SpecResult, b: SpecResult) -> SpecResult {
    if a.satisfied { return spec_ok(); }
    if b.satisfied { return spec_ok(); }
    return b;
}

fn spec_not(a: SpecResult, reason_if_satisfied: const u8[:]) -> SpecResult {
    if a.satisfied { return spec_fail(reason_if_satisfied); }
    return spec_ok();
}

// ---------------------------------------------------------------------------
// Unit of Work (Atomic Transaction + Outbox Staging State Machine)
// ---------------------------------------------------------------------------

enum UowState {
    Idle,
    Active,
    Committed,
    RolledBack,
    Failed,
}

root struct UnitOfWork {
    state: UowState = UowState.Idle,
    tx_id: u8[..63] = "",
    started_at_ms: i64 = 0,
    dirty_count: i64 = 0,
    outbox_records: DomainEventRecord[>..<] = [],
    outbox_arena: u8[>..] = [],
}

fn uow_outbox_payload(u: const UnitOfWork&, idx: i64) -> const u8[:] {
    let r = u.outbox_records[idx];
    return u.outbox_arena[r.payload_offset..r.payload_offset + r.payload_len];
}

fn uow_begin(u: UnitOfWork&) -> DomainError {
    let ok = match u.state { Idle => true, Committed => true, RolledBack => true, _ => false };
    if !ok {
        return err_invariant("uow_already_active", "unit of work is already active or failed");
    }
    let tid = entity_id_new("tx");
    u.state = UowState.Active;
    u.tx_id = tid.raw;
    u.started_at_ms = now_ms();
    u.dirty_count = 0;
    u.outbox_records.clear();
    u.outbox_arena.clear();
    return ok_err();
}

fn uow_mark_dirty(u: UnitOfWork&) -> DomainError {
    let active = match u.state { Active => true, _ => false };
    if !active {
        return err_invariant("uow_not_active", "cannot mutate outside an active unit of work");
    }
    u.dirty_count += 1;
    return ok_err();
}

fn uow_stage_events(u: UnitOfWork&, src: EventCollector&) -> DomainError {
    let active = match u.state { Active => true, _ => false };
    if !active {
        return err_invariant("uow_not_active", "cannot stage events outside an active unit of work");
    }
    for i in src.records.len {
        let r = src.records[i];
        let payload = collector_payload(src, i);
        let off = u.outbox_arena.len;
        u.outbox_arena.append(payload);
        var copy = r;
        copy.payload_offset = off;
        copy.payload_len = payload.len;
        u.outbox_records.push(copy);
    }
    collector_clear(src);
    return ok_err();
}

fn uow_commit(u: UnitOfWork&) -> DomainError {
    let active = match u.state { Active => true, _ => false };
    if !active {
        return err_invariant("uow_not_active", "cannot commit inactive unit of work");
    }
    u.state = UowState.Committed;
    return ok_err();
}

fn uow_rollback(u: UnitOfWork&) {
    u.outbox_records.clear();
    u.outbox_arena.clear();
    u.dirty_count = 0;
    u.state = UowState.RolledBack;
}

// Dispatch staged domain events in order to an in-process listener block after commit.
// Callback signature: `{ record, payload_json => ... }`.
fn uow_dispatch_events<Listener>(u: const UnitOfWork&) -> i64 {
    let committed = match u.state { Committed => true, _ => false };
    if !committed { return 0; }
    for i in u.outbox_records.len {
        let rec = u.outbox_records[i];
        let payload = uow_outbox_payload(u, i);
        Listener(rec, payload);
    }
    return u.outbox_records.len;
}

// ---------------------------------------------------------------------------
// Compile-Time Declarative DDD Event Bus & Architecture Introspection (v0.4.0)
// Subscribers declare `@kboot_ddd::EventListener("order.created")` (or "*")
// in `namespace kboot_listeners` with signature:
//   fn kboot_listeners::on_order(ctx: Ctx&, rec: const DomainEventRecord&, payload_json: const u8[:])
// ---------------------------------------------------------------------------

fn dispatch_domain_event<Ctx>(ctx: Ctx&, rec: const DomainEventRecord&, payload_json: const u8[:]) -> i64 {
    var handled: i64 = 0;
    const for <Name, Handler, Meta> in decorated<EventListener, namespace kboot_listeners> {
        if Meta.event_name == "*" || Meta.event_name == rec.event_type[..] {
            Handler(ctx, rec, payload_json);
            handled += 1;
        }
    }
    return handled;
}

fn uow_dispatch_listeners<Ctx>(u: const UnitOfWork&, ctx: Ctx&) -> i64 {
    let committed = match u.state { Committed => true, _ => false };
    if !committed { return 0; }
    var total: i64 = 0;
    for i in u.outbox_records.len {
        let rec = u.outbox_records[i];
        let payload = uow_outbox_payload(u, i);
        total += dispatch_domain_event(ctx, rec, payload);
    }
    return total;
}

fn ddd_manifest_json(out: u8[>..]&) {
    out.append("{\"aggregates\":[");
    var ac: i64 = 0;
    const for <Name, AType, Meta> in decorated<Aggregate, namespace kboot_models> {
        if ac > 0 { out.push(','); }
        out.append("{\"type\":"); json::format_string(out, Name);
        out.append(",\"name\":"); json::format_string(out, Meta.name);
        out.append(",\"context\":"); json::format_string(out, Meta.context);
        out.push('}');
        ac += 1;
    }
    out.append("],\"listeners\":[");
    var lc: i64 = 0;
    const for <Name, Handler, Meta> in decorated<EventListener, namespace kboot_listeners> {
        if lc > 0 { out.push(','); }
        out.append("{\"handler\":"); json::format_string(out, Name);
        out.append(",\"event\":"); json::format_string(out, Meta.event_name);
        out.push('}');
        lc += 1;
    }
    out.append("]}");
}
