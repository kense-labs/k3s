import std;
import specs.verify_workload_model;
import specs.agent_join_model;
import specs.resource_version_cas_model;
import specs.verify_job_model;
import specs.secret_rotation_model;

fn main() {
    verify_workload_model::check_model();
    resource_version_cas_model::check_model();
    agent_join_model::check_model();
    verify_job_model::check_model();
    secret_rotation_model::check_model();
}
