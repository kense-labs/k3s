// Bounded DeploymentReconcile.tla exploration using the production replica delta.
namespace deployment_reconcile;
import std;
import src.domain.workload_ctx;

const STALE_WRITE: i64 = 1;
const OVERSHOOT: i64 = 2;
const TERMINATING_READY: i64 = 3;

struct State {
    owner: i64 = -1,
    fence: i64 = 0,
    expired: bool = true,
    held: i64[3] = [0; 3],
    active: i64 = 0,
    terminating: i64 = 0,
    ready: i64 = 0,
    stale: bool = false,
    cycled: bool = false,
}

fn same(a: const State&, b: const State&) -> bool {
    return a.owner == b.owner && a.fence == b.fence && a.expired == b.expired &&
           a.held[..] == b.held[..] && a.active == b.active && a.terminating == b.terminating &&
           a.ready == b.ready && a.stale == b.stale && a.cycled == b.cycled;
}

fn enqueue(queue: State[>..]&, next: const State&, generated: i64&) {
    generated += 1;
    for j in queue.len {
        if same(queue[j], next) { return; }
    }
    queue.push(next);
}

fn valid(s: const State&, actor: i64) -> bool {
    return s.owner == actor && !s.expired && s.held[actor] == s.fence;
}

fn explore(actors: i64, desired: i64, mutant: i64) -> i64 {
    assert(actors == 2 || actors == 3);
    var queue: State[>..] = [];
    queue.push(State {});
    var generated: i64 = 1;
    var cursor: i64 = 0;
    while cursor < queue.len {
        let s = queue[cursor];
        cursor += 1;
        var leaders: i64 = 0;
        for i in actors { if valid(s, i) { leaders += 1; } }
        if s.stale || leaders > 1 { return STALE_WRITE; }
        if s.active > desired { return OVERSHOOT; }
        if s.ready > s.active { return TERMINATING_READY; }
        let before = generated;
        let active = s.active;
        guard active >= 0 else { return -1; }
        let delta = workload_ctx::deployment_reconcile_delta(desired, active);
        let complete = s.active == desired && s.ready == desired && s.terminating == 0;
        for i in actors {
            if s.expired && s.fence < 4 {
                var next = s;
                next.fence += 1;
                next.held[i] = next.fence;
                next.owner = i;
                next.expired = false;
                // TLC enumerates each enabled disjunct in AcquireLease, including
                // overlapping guards. Deduplication happens after generation.
                if s.fence < 2 { enqueue(queue, next, generated); }
                if s.active < desired { enqueue(queue, next, generated); }
                if s.ready != s.active { enqueue(queue, next, generated); }
            }
            let leader = valid(s, i);
            if s.held[i] > 0 && (leader || mutant == STALE_WRITE) &&
               (delta > 0 || (mutant == OVERSHOOT && delta == 0)) {
                var next = s;
                next.active += 1;
                next.stale = s.stale || !leader;
                enqueue(queue, next, generated);
            }
            if s.held[i] > 0 && leader && s.ready != s.active {
                var next = s;
                next.ready = if mutant == TERMINATING_READY { s.active + s.terminating } else { s.active };
                enqueue(queue, next, generated);
            }
            if leader && complete {
                var next = s;
                next.owner = -1;
                next.expired = true;
                enqueue(queue, next, generated);
            }
        }
        if !s.expired && s.owner != -1 && s.fence < 2 {
            var next = s;
            next.expired = true;
            enqueue(queue, next, generated);
        }
        if s.active > 0 && s.terminating == 0 && !s.cycled {
            var next = s;
            next.active -= 1;
            next.terminating += 1;
            if next.ready > next.active { next.ready = next.active; }
            next.cycled = true;
            enqueue(queue, next, generated);
        }
        if s.terminating > 0 {
            var next = s;
            next.terminating -= 1;
            enqueue(queue, next, generated);
        }
        if complete && s.owner == -1 { generated += 1; }
        assert(generated > before);
    }
    print("DeploymentReconcile actors=", actors, " distinct=", queue.len, " generated=", generated);
    // Counts include the initial state and terminal stuttering steps.
    if actors == 2 { assert(generated == 511 && queue.len == 211); }
    else { assert(generated == 1777 && queue.len == 646); }
    return 0;
}

fn check_model() {
    for size in 2..4 {
        assert(explore(size, size, 0) == 0);
        for mutant in 1..4 { assert(explore(size, size, mutant) == mutant); }
    }
    print("PASS DeploymentReconcile 2 bounds, 3 mutants per bound");
}
