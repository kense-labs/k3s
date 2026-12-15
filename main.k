// K3s — Single-Binary Enterprise K-Language Kubernetes (KBoot 4-Layer DDD + Native TLS 1.3 + krun Runtime)
import os;
import src.interfaces.cli;

fn main() {
    let runtime = [embed_file("build/runtime/id"), embed_file("build/runtime/krun"),
                   embed_file("build/runtime/knix"), embed_file("build/runtime/knix-bootstrap")];
    exit(cli::main_cli(runtime[..]) as! i32);
}
