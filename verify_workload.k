// Small verification root. Import the production implementation directly.
import std;
import src.domain.workload_ctx;

fn main() {
    assert(workload_ctx::deployment_reconcile_delta(3, 1) == 2);
    assert(workload_ctx::deployment_reconcile_delta(1, 3) == -2);
    assert(workload_ctx::deployment_reconcile_delta(0, 0) == 0);
    assert(workload_ctx::deployment_reconcile_delta(-1, 2) == -2);
}
