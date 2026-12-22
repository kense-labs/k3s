// SecretRotation.tla models key identifiers and lengths, never key material.
namespace secret_rotation_model;
import std;
import .state_space;

const STEADY: i64 = 0;
const PREPARED: i64 = 1;
const ROTATING: i64 = 2;
const OVERWRITE: i64 = 1;
const PREMATURE: i64 = 2;
const PARTIAL: i64 = 3;
const TRUNCATE: i64 = 4;
const DISCARD: i64 = 5;
const WRITE: i64 = 1;
const PREPARE: i64 = 2;
const PROMOTE: i64 = 3;
const BEGIN: i64 = 4;
const REWRITE: i64 = 5;
const COMMIT: i64 = 6;
const ABORT: i64 = 7;

struct State {
    primary: i64 = 1,
    other: i64 = 0,
    stage: i64 = STEADY,
    rows: i64[3] = [1; 3],
    target: i64 = 0,
    draft: i64[3] = [1; 3],
    left: bool[3] = [false; 3],
    sizes: i64[3] = [8100,1800,1800],
    pending: i64[3] = [8100,1800,1800],
    wrapped: bool[4] = [false,true,false,false],
}

struct Step {
    parent: i64,
    action: i64,
    arg: i64,
}

fn check(s: const State&, count: i64) -> i64 {
    for i in count {
        if s.rows[i] != s.primary && !(s.stage == ROTATING && s.rows[i] == s.other) { return 1; }
        if s.stage == STEADY && (s.other != 0 || s.rows[i] != s.primary) { return 2; }
        if s.sizes[i] != (if i == 0 { 8100 } else { 1800 }) { return 3; }
    }
    for k in 1..4 {
        if s.wrapped[k] != (k == s.primary || k == s.other) { return 4; }
    }
    return 0;
}

fn apply_step(s: State&, count: i64, fault: i64, action: i64, arg: i64) -> bool {
    let k = arg;
    if action == WRITE {
        if s.target != 0 { return false; }
        s.rows[arg] = s.primary;
    } else if action == PREPARE || action == PROMOTE {
        if s.target != 0 || (s.stage == ROTATING && fault != OVERWRITE) || k == s.primary { return false; }
        if action == PROMOTE && s.other != 0 && k != s.other { return false; }
        s.wrapped = [false; 4];
        s.wrapped[k] = true;
        if action == PREPARE || fault != DISCARD { s.wrapped[s.primary] = true; }
        if action == PREPARE {
            s.stage = PREPARED;
            s.other = k;
        } else {
            s.stage = ROTATING;
            s.other = s.primary;
            s.primary = k;
        }
    } else if action == BEGIN {
        if s.target != 0 { return false; }
        s.pending = s.sizes;
        s.draft = s.rows;
        s.target = k;
        for i in count { s.left[i] = true; }
    } else if action == REWRITE {
        if !s.left[arg] { return false; }
        s.pending[arg] = if fault == TRUNCATE { 1800 } else { s.sizes[arg] };
        s.draft[arg] = s.target;
        s.left[arg] = false;
    } else if action == COMMIT {
        if s.target == 0 { return false; }
        for i in count { if s.left[i] && fault != PREMATURE { return false; } }
        s.wrapped = [false; 4];
        s.wrapped[s.target] = true;
        s.sizes = s.pending;
        s.primary = s.target;
        s.other = 0;
        s.stage = STEADY;
        s.rows = s.draft;
        s.target = 0;
    } else {
        assert(action == ABORT);
        if s.target == 0 { return false; }
        if fault == PARTIAL { s.rows = s.draft; }
        s.left = [false; 3];
        s.target = 0;
    }
    return true;
}

// Only newly discovered states get a predecessor. Replay the shortest BFS
// witness from Init and verify each intermediate state against the queue.
fn replay(q: const state_space::Queue<State>&, steps: const Step[:], count: i64, fault: i64, failure: i64) {
    var path: i64[>..] = [];
    var index = q.cursor - 1;
    while index > 0 {
        path.push(index);
        assert(steps[index].parent >= 0 && steps[index].parent < index);
        index = steps[index].parent;
    }
    var state = State {};
    var line: u8[>..] = [];
    let names: u8[..10][8] = ["Init","Write","Prepare","Promote","Begin","Rewrite","Commit","Abort"];
    for i in path.len {
        let idx = path[path.len - 1 - i];
        let step = steps[idx];
        assert(check(state, count) == 0);
        assert(apply_step(state, count, fault, step.action, step.arg));
        assert(state == q.states[idx]);
        format(line, " ", names[step.action][..]);
        if step.action == WRITE || step.action == REWRITE { format(line, "(", step.arg + 1, ")"); }
        else if step.action <= BEGIN { format(line, "(", step.arg, ")"); }
    }
    assert(path.len > 0 && check(state, count) == failure);
    print("SecretRotation count=", count, " mutant=", fault, " invariant=", failure, " replay=Init", line[..]);
}

fn explore(count: i64, fault: i64) -> i64 {
    assert(count == 2 || count == 3);
    var q = state_space::Queue<State> {};
    var steps: Step[>..] = [];
    steps.push(Step { -1,0,0 });
    // Equal states, including Init revisited through a self-loop, must use the same hint.
    state_space::enqueue(q, State {}, 1);
    while q.cursor < q.states.len {
        let s = state_space::take(q);
        let failure = check(s, count);
        if failure != 0 {
            replay(q, steps[..], count, fault, failure);
            return failure;
        }
        let before = q.generated;
        for action in 1..8 {
            let row = action == WRITE || action == REWRITE;
            let start: i64 = if row { 0 } else { 1 };
            let end = if row { count } else if action <= BEGIN { 4 } else { 2 };
            for arg in start..end {
                var next = s;
                if !apply_step(next, count, fault, action, arg) { continue; }
                var hint = next.primary + 5 * next.other + 17 * next.target + 47 * next.stage;
                for i in count {
                    hint += (next.rows[i] - 1) * (i + 3) + (next.draft[i] - 1) * (i + 11);
                    if next.left[i] { hint += 29 * (i + 1); }
                }
                let n = q.states.len;
                state_space::enqueue(q, next, hint);
                if q.states.len > n { steps.push(Step { q.cursor - 1, action, arg }); }
            }
        }
        assert(q.generated > before);
    }
    print("SecretRotation count=", count, " distinct=", q.states.len, " generated=", q.generated);
    if count == 2 { assert(q.states.len == 651 && q.generated == 2377); }
    else { assert(q.states.len == 2475 && q.generated == 10684); }
    return 0;
}

fn check_model() {
    let expected: i64[6] = [0,1,1,1,3,4];
    for count in 2..4 {
        for fault in 6 { assert(explore(count, fault) == expected[fault]); }
    }
    print("PASS SecretRotation 2 bounds, 5 mutants per bound");
}
