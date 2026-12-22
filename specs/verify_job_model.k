// Bounded PvcBindingAndJobCompletion.tla with a production Job oracle.
namespace verify_job_model;
import std;
import specs.state_space;
import src.domain.enterprise_ctx;

const DOUBLE_BIND: i64 = 1;
const OVER_PARALLEL: i64 = 2;
const EARLY_COMPLETE: i64 = 3;
const ACTIVE: i64 = 0;
const COMPLETE: i64 = 1;
const FAILED: i64 = 2;
const PARALLELISM: i64 = 2;

struct State {
    bound: bool[3] = [false; 3],
    volume: i64[3] = [-1; 3],
    owner: i64[3] = [-1; 3],
    active: i64 = 0,
    succeeded: i64 = 0,
    failed: i64 = 0,
    status: i64 = ACTIVE,
}

fn enqueue(q: state_space::Queue<State>&, s: const State&) {
    var hint = s.active + 3 * s.succeeded + 17 * s.failed;
    for i in 3 { hint = hint * 5 + s.volume[i]; }
    state_space::enqueue(q, s, hint);
}

// The controller may issue a batch. Count consecutive legal one-pod
// transitions from the same observation to determine the expected size.
fn check_job(s: const State&, goal: i64, limit: i64) {
    var job = enterprise_ctx::JobAggregate {
        completions: goal, parallelism: PARALLELISM, backoff_limit: limit, ..
    };
    var expected: i64 = 0;
    while s.active + expected < PARALLELISM &&
          s.active + expected + s.succeeded < goal && s.failed <= limit {
        expected += 1;
    }
    let count = enterprise_ctx::job_reconcile_evaluate(job, s.active, s.succeeded, s.failed);
    assert(count == expected);
    assert(job.active == s.active && job.succeeded == s.succeeded && job.failed == s.failed);
    if s.status == COMPLETE { assert(job.status[..] == "Complete"); }
    else if s.status == FAILED { assert(job.status[..] == "Failed"); }
    else { assert(job.status[..] == "Active"); }
}

fn explore(size: i64, mutant: i64) -> i64 {
    assert(size == 2 || size == 3);
    let goal = size + 1;
    let limit = size - 1;
    var q = state_space::Queue<State> {};
    enqueue(q, State {});
    // Bind, spawn, succeed, fail, drain, done.
    var actions: i64[6] = [0; 6];
    while q.cursor < q.states.len {
        let s = state_space::take(q);
        let before = q.generated;
        var all_bound = true;
        for i in size {
            if !s.bound[i] { all_bound = false; }
            for j in size {
                if i != j && s.volume[i] != -1 && s.volume[i] == s.volume[j] { return DOUBLE_BIND; }
            }
        }
        if s.active > PARALLELISM { return OVER_PARALLEL; }
        if (s.status == COMPLETE && s.succeeded < goal) ||
           (s.status == FAILED && s.failed <= limit) { return EARLY_COMPLETE; }
        if mutant == 0 { check_job(s, goal, limit); }
        for i in size {
            if s.bound[i] { continue; }
            for v in size {
                if s.owner[v] != -1 && mutant != DOUBLE_BIND { continue; }
                var next = s;
                next.bound[i] = true;
                next.volume[i] = v;
                next.owner[v] = i;
                enqueue(q, next);
                actions[0] += 1;
            }
        }
        if s.status == ACTIVE {
            if (s.active < PARALLELISM || (mutant == OVER_PARALLEL && s.active == PARALLELISM)) &&
               s.active + s.succeeded < goal && s.failed <= limit {
                var next = s;
                next.active += 1;
                enqueue(q, next);
                actions[1] += 1;
            }
            if s.active > 0 {
                var success = s;
                success.active -= 1;
                success.succeeded += 1;
                if success.succeeded >= goal || mutant == EARLY_COMPLETE { success.status = COMPLETE; }
                enqueue(q, success);
                actions[2] += 1;
                var failure = s;
                failure.active -= 1;
                failure.failed += 1;
                if failure.failed > limit { failure.status = FAILED; }
                enqueue(q, failure);
                actions[3] += 1;
            }
        } else if s.active > 0 {
            var next = s;
            next.active -= 1;
            enqueue(q, next);
            actions[4] += 1;
        } else if all_bound {
            enqueue(q, s);
            actions[5] += 1;
        }
        assert(q.generated > before);
    }
    print("PvcBindingAndJobCompletion claims=", size, " distinct=", q.states.len, " generated=", q.generated);
    if size == 2 {
        assert(q.states.len == 161 && q.generated == 419);
        assert(actions[..] == [184,70,70,70,14,10]);
    } else {
        assert(q.states.len == 1462 && q.generated == 4996);
        assert(actions[..] == [2709,714,714,714,102,42]);
    }
    return 0;
}

fn check_model() {
    for size in 2..4 {
        assert(explore(size, 0) == 0);
        for mutant in 1..4 { assert(explore(size, mutant) == mutant); }
    }
    print("PASS PvcBindingAndJobCompletion 2 bounds, 3 mutants per bound");
}
