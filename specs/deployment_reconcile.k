// Bounded DeploymentReconcile.tla exploration using the production replica delta.
namespace deployment_reconcile;
import std;
import specs.state_space;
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

fn enqueue(q: state_space::Queue<State>&, s: const State&) {
    let hint = s.owner + 5 * s.fence + 23 * s.active + 71 * s.ready + 109 * s.terminating;
    state_space::enqueue(q, s, hint);
}

fn valid(s: const State&, actor: i64) -> bool {
    return s.owner == actor && !s.expired && s.held[actor] == s.fence;
}

fn explore(actors: i64, desired: i64, mutant: i64) -> i64 {
    assert(actors == 2 || actors == 3);
    var q = state_space::Queue<State> {};
    enqueue(q, State {});
    while q.cursor < q.states.len {
        let s = state_space::take(q);
        var leaders: i64 = 0;
        for i in actors { if valid(s, i) { leaders += 1; } }
        if s.stale || leaders > 1 { return STALE_WRITE; }
        if s.active > desired { return OVERSHOOT; }
        if s.ready > s.active { return TERMINATING_READY; }
        let before = q.generated;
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
                if s.fence < 2 { enqueue(q, next); }
                if s.active < desired { enqueue(q, next); }
                if s.ready != s.active { enqueue(q, next); }
            }
            let leader = valid(s, i);
            if s.held[i] > 0 && (leader || mutant == STALE_WRITE) &&
               (delta > 0 || (mutant == OVERSHOOT && delta == 0)) {
                var next = s;
                next.active += 1;
                next.stale = s.stale || !leader;
                enqueue(q, next);
            }
            if s.held[i] > 0 && leader && s.ready != s.active {
                var next = s;
                next.ready = if mutant == TERMINATING_READY { s.active + s.terminating } else { s.active };
                enqueue(q, next);
            }
            if leader && complete {
                var next = s;
                next.owner = -1;
                next.expired = true;
                enqueue(q, next);
            }
        }
        if !s.expired && s.owner != -1 && s.fence < 2 {
            var next = s;
            next.expired = true;
            enqueue(q, next);
        }
        if s.active > 0 && s.terminating == 0 && !s.cycled {
            var next = s;
            next.active -= 1;
            next.terminating += 1;
            if next.ready > next.active { next.ready = next.active; }
            next.cycled = true;
            enqueue(q, next);
        }
        if s.terminating > 0 {
            var next = s;
            next.terminating -= 1;
            enqueue(q, next);
        }
        if complete && s.owner == -1 { q.generated += 1; }
        assert(q.generated > before);
    }
    print("DeploymentReconcile actors=", actors, " distinct=", q.states.len, " generated=", q.generated);
    // Counts include the initial state and terminal stuttering steps.
    if actors == 2 { assert(q.generated == 511 && q.states.len == 211); }
    else { assert(q.generated == 1777 && q.states.len == 646); }
    return 0;
}

fn check_model() {
    for size in 2..4 {
        assert(explore(size, size, 0) == 0);
        for mutant in 1..4 { assert(explore(size, size, mutant) == mutant); }
    }
    print("PASS DeploymentReconcile 2 bounds, 3 mutants per bound");
}
