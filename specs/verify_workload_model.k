// Small verification root. Import the production implementation directly.
namespace verify_workload_model;
import std;
import specs.state_space;
import specs.deployment_reconcile;
import src.domain.workload_ctx;
import src.domain.raft_ctx;
import src.domain.cluster_ctx;

fn check_model() {
    assert(cluster_ctx::defer_snapshot(2,1,2));
    assert(!cluster_ctx::defer_snapshot(0,1,2));
    assert(!cluster_ctx::defer_snapshot(1,2,2));
    assert(!cluster_ctx::defer_snapshot(1,3,2));
    assert(workload_ctx::may_project_volume(true,true,true,false,false,true));
    assert(workload_ctx::may_project_volume(true,true,false,true,false,true));
    assert(!workload_ctx::may_project_volume(false,true,true,false,false,true));
    assert(!workload_ctx::may_project_volume(true,true,true,false,true,true));
    assert(!workload_ctx::may_project_volume(true,true,true,false,false,false));
    assert(raft_ctx::can_publish_join(true,1,0,1,0));
    assert(!raft_ctx::can_publish_join(true,1,0,2,0));
    assert(!raft_ctx::can_publish_join(true,1,0,1,1));
    assert(!raft_ctx::can_publish_join(false,1,0,1,0));
    assert(!cluster_ctx::checkpoint_due(3,2));
    assert(!cluster_ctx::checkpoint_due(1,1000));
    assert(cluster_ctx::checkpoint_due(1,1001));
    assert(cluster_ctx::checkpoint_due(9223372036854774807,9223372036854775807));
    assert(workload_ctx::compensate_start(true,false,true,true,true));
    assert(!workload_ctx::compensate_start(true,true,true,true,true));
    assert(!workload_ctx::compensate_start(false,false,true,true,true));
    assert(!raft_ctx::has_write_quorum(0, 0));
    assert(!raft_ctx::has_write_quorum(3, 1));
    assert(raft_ctx::has_write_quorum(3, 2));
    assert(!raft_ctx::has_write_quorum(3, 4));
    assert(!raft_ctx::has_write_quorum(4, 2));
    assert(raft_ctx::has_write_quorum(9223372036854775807, 4611686018427387904));
    assert(!workload_ctx::watch_history_expired(1, 10001));
    assert(workload_ctx::watch_history_expired(1, 10002));
    assert(!workload_ctx::watch_history_expired(9223372036854775807, 9223372036854775807));
    state_space::check_collisions();
    deployment_reconcile::check_model();
    assert(workload_ctx::deployment_reconcile_delta(3, 1) == 2);
    assert(workload_ctx::deployment_reconcile_delta(1, 3) == -2);
    assert(workload_ctx::deployment_reconcile_delta(0, 0) == 0);
    assert(workload_ctx::deployment_reconcile_delta(-1, 2) == -2);
}
