// Independent bounded exploration of specs/tla/ResourceVersionCAS.tla.
// Enumerate the complete state (including loaded versions and retry history).
import std;

const INIT: i64 = 0;
const LOADED: i64 = 1;
const CONFLICT: i64 = 2;
const DONE: i64 = 3;
const NO_LOST_UPDATE: i64 = 1;
const MONOTONIC_RV: i64 = 2;
const OUTBOX_MATCHES: i64 = 3;

struct State {
    version: i64 = 1,
    rv: i64 = 1,
    commits: i64 = 0,
    outbox: i64 = 0,
    loaded: i64[3] = [0; 3],
    pc: i64[3] = [0; 3],
    retried: bool[3] = [false; 3],
}

fn same(a: const State&, b: const State&) -> bool {
    if a.version != b.version || a.rv != b.rv || a.commits != b.commits || a.outbox != b.outbox { return false; }
    for i in 3 {
        if a.pc[i] != b.pc[i] || a.loaded[i] != b.loaded[i] || a.retried[i] != b.retried[i] { return false; }
    }
    return true;
}

fn violation(s: const State&) -> i64 {
    if s.version != 1 + s.commits { return NO_LOST_UPDATE; }
    if s.rv < 1 || s.rv != 1 + s.commits { return MONOTONIC_RV; }
    if s.outbox != s.commits { return OUTBOX_MATCHES; }
    return 0;
}

fn explore(actors: i64, mutant: i64) -> i64 {
    assert(actors == 2 || actors == 3);
    var queue: State[>..] = [];
    queue.push(State {});
    var cursor: i64 = 0;
    var generated: i64 = 1;
    while cursor < queue.len {
        let state = queue[cursor];
        cursor += 1;
        let failure = violation(state);
        if failure != 0 { return failure; }
        var done: i64 = 0;
        let before = generated;
        for i in actors {
            let pc = state.pc[i];
            if pc == DONE { done += 1; continue; }
            // A conflict may be surfaced immediately or retried once.
            let choices: i64 = if pc == CONFLICT && !state.retried[i] { 2 } else { 1 };
            for choice in choices {
                var next = state;
                if pc == INIT {
                    next.loaded[i] = state.version;
                    next.pc[i] = LOADED;
                } else if pc == LOADED {
                    if state.version == state.loaded[i] || mutant == NO_LOST_UPDATE {
                        next.version = state.loaded[i] + 1;
                        if mutant != MONOTONIC_RV { next.rv += 1; }
                        next.commits += 1;
                        if mutant != OUTBOX_MATCHES { next.outbox += 1; }
                        next.pc[i] = DONE;
                    } else { next.pc[i] = CONFLICT; }
                } else {
                    assert(pc == CONFLICT);
                    if choice == 0 { next.pc[i] = DONE; }
                    else { next.pc[i] = INIT; next.retried[i] = true; }
                }
                generated += 1;
                var seen = false;
                for j in queue.len {
                    if same(queue[j], next) { seen = true; break; }
                }
                if !seen { queue.push(next); }
            }
        }
        if done == actors { generated += 1; } // Done stutters in the TLC model.
        assert(generated > before);
    }
    // Independent TLC counts for the two bounds. A missing branch fails here.
    if actors == 2 { assert(queue.len == 21 && generated == 28); }
    else { assert(queue.len == 309 && generated == 497); }
    print("ResourceVersionCAS actors=", actors, " distinct=", queue.len, " generated=", generated);
    return 0;
}

fn main() {
    for actors in 2..4 {
        assert(explore(actors, 0) == 0);
        for mutant in 1..4 { assert(explore(actors, mutant) == mutant); }
    }
    print("PASS ResourceVersionCAS 2 bounds, 3 mutants per bound");
}
