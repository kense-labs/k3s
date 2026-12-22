// Bounded AgentJoinAndLeaseFailover.tla. The token domain has one valid
// token and actors - 1 distinct invalid tokens at each configured bound.
namespace agent_join_model;
import std;
import .state_space;

const UNAUTHENTICATED: i64 = 1;
const DUAL_CONTAINER: i64 = 2;
const STALE_STATUS: i64 = 3;
const PENDING: i64 = 0;
const SCHEDULED: i64 = 1;
const RUNNING: i64 = 2;
const TERMINATING: i64 = 3;
const PURGED: i64 = 4;

struct State {
    joined: bool[3] = [false; 3],
    rejected: bool = false,
    node: i64 = -1,
    phase: i64 = PENDING,
    version: i64 = 1,
    deleted: bool = false,
    container: bool[3] = [false; 3],
    loaded: i64[3] = [0; 3],
    started: bool[3] = [false; 3],
    stale: bool = false,
}

fn enqueue(q: state_space::Queue<State>&, s: const State&) {
    let hint = s.node + 5 * s.phase + 31 * s.version;
    state_space::enqueue(q, s, hint);
}

fn explore(actors: i64, mutant: i64) -> i64 {
    assert(actors == 2 || actors == 3);
    var q = state_space::Queue<State> {};
    enqueue(q, State {});
    // Join, reject, schedule, start, commit, cleanup, delete, done.
    var actions: i64[8] = [0; 8];
    while q.cursor < q.states.len {
        let s = state_space::take(q);
        var live: i64 = 0;
        var idle = true;
        for i in actors {
            if s.container[i] { live += 1; }
            if s.started[i] { idle = false; }
        }
        if s.node != -1 && !s.joined[s.node] { return UNAUTHENTICATED; }
        if live > 1 { return DUAL_CONTAINER; }
        if s.stale || (s.deleted && s.phase == RUNNING) ||
           (s.phase == PURGED && live > 0) { return STALE_STATUS; }
        let before = q.generated;
        for i in actors {
            if !s.joined[i] {
                var joined = s;
                joined.joined[i] = true;
                enqueue(q, joined);
                actions[0] += 1;
                if !s.rejected {
                    var rejected = s;
                    rejected.rejected = true;
                    for token in 1..actors {
                        enqueue(q, rejected);
                        actions[1] += 1;
                    }
                }
            }
            if (s.joined[i] || mutant == UNAUTHENTICATED) && s.phase == PENDING &&
               s.node == -1 && !s.deleted {
                var next = s;
                next.node = i;
                next.phase = SCHEDULED;
                next.version += 1;
                enqueue(q, next);
                actions[2] += 1;
            }
            if s.joined[i] && (s.node == i || mutant == DUAL_CONTAINER) &&
               s.phase == SCHEDULED && !s.deleted && !s.started[i] && !s.container[i] {
                var next = s;
                next.container[i] = true;
                next.loaded[i] = s.version;
                next.started[i] = true;
                enqueue(q, next);
                actions[3] += 1;
            }
            if s.started[i] {
                var next = s;
                next.started[i] = false;
                if mutant == STALE_STATUS ||
                   (s.version == s.loaded[i] && !s.deleted && s.phase == SCHEDULED) {
                    next.phase = RUNNING;
                    next.version += 1;
                    next.stale = s.stale || s.deleted || s.version != s.loaded[i];
                } else { next.container[i] = false; }
                enqueue(q, next);
                actions[4] += 1;
            }
            if s.deleted && s.phase == TERMINATING && s.node == i && !s.started[i] {
                var next = s;
                next.container[i] = false;
                next.phase = PURGED;
                next.version += 1;
                enqueue(q, next);
                actions[5] += 1;
            }
        }
        if !s.deleted && (s.phase == SCHEDULED || s.phase == RUNNING) {
            var next = s;
            next.deleted = true;
            next.phase = TERMINATING;
            next.version += 1;
            enqueue(q, next);
            actions[6] += 1;
        }
        if s.phase == PURGED && idle {
            enqueue(q, s);
            actions[7] += 1;
        }
        assert(q.generated > before);
    }
    print("AgentJoinAndLeaseFailover actors=", actors, " distinct=", q.states.len, " generated=", q.generated);
    if actors == 2 {
        assert(q.states.len == 88 && q.generated == 177);
        assert(actions[..] == [48,24,8,8,16,24,24,24]);
    } else {
        assert(q.states.len == 256 && q.generated == 841);
        assert(actions[..] == [264,264,24,24,48,72,72,72]);
    }
    return 0;
}

fn check_model() {
    for actors in 2..4 {
        assert(explore(actors, 0) == 0);
        for mutant in 1..4 { assert(explore(actors, mutant) == mutant); }
    }
    print("PASS AgentJoinAndLeaseFailover 2 bounds, 3 mutants per bound");
}
