import std;
import net;
import k3s from "..";
import k3s.src.infrastructure.node_relay;
import k3s.src.infrastructure.cri_runtime;
import k3s.src.domain.cluster_ctx;

fn main() {
    let rt = cri_runtime::RuntimeClient { .. };
    var pool = node_relay::RelayPool { .. };
    // No preceding thread_spawn. K's first joinable thread has ID zero.
    for round in 3 {
        let fd = net::listen_tcp("127.0.0.1",0);
        assert(fd > 0);
        let port = net::local_port(fd);
        assert(port > 0);
        node_relay::start_relay_pool(fd,rt,"relay-test",pool);
        assert(pool.active && cluster_ctx::proxy_thread_started(pool.accept_tid));
        if round == 0 { assert(pool.accept_tid == 0); }
        let client = net::connect_tcp("127.0.0.1",port,1000);
        assert(client > 0);
        net::close(client);
        node_relay::stop_relay_pool(pool);
        assert(!pool.active);
        node_relay::stop_relay_pool(pool);
        let next = net::listen_tcp("127.0.0.1",port);
        assert(next > 0);
        net::close(next);
    }
}
