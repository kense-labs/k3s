// Append-only BFS queue. Every model supplies a deterministic hint derived
// from the state. The hint only partitions the search, never proves equality.
namespace state_space;

root struct Queue<T> {
    states: T[>..] = [],
    heads: i64[256] = [0; 256],
    links: i64[>..] = [],
    generated: i64 = 0,
    cursor: i64 = 0,
}

fn bucket(hint: i64) -> i64
    ensures in_range: result >= 0 && result < 256
{
    return hint & 255;
}

fn enqueue<T>(q: Queue<T>&, state: const T&, hint: i64) {
    q.generated += 1;
    let slot = bucket(hint);
    // One-based links reserve zero for the end of each chain.
    var link = q.heads[slot];
    while link != 0 {
        let i = link - 1;
        if q.states[i] == state { return; }
        link = q.links[i];
    }
    q.links.push(q.heads[slot]);
    q.states.push(state);
    q.heads[slot] = q.states.len;
}

fn take<T>(q: Queue<T>&) -> T {
    let i = q.cursor;
    q.cursor += 1;
    return q.states[i];
}

// Exercise FIFO ordering and exact equality across a chain longer than
// the bucket count, including changes to the final array element.
struct Probe {
    fields: i64[3] = [0; 3],
    flag: bool = false,
}

fn check_collisions() {
    var q = Queue<Probe> {};
    for i in 300 {
        var s = Probe {};
        s.fields[2] = i / 2;
        s.flag = i % 2 == 1;
        enqueue(q, s, -1);
    }
    for i in 300 {
        let s = take(q);
        assert(s.fields[2] == i / 2 && s.flag == (i % 2 == 1));
        enqueue(q, s, -1);
    }
    assert(q.states.len == 300 && q.generated == 600 && q.cursor == q.states.len);
}
