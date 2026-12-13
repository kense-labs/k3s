// K3s — Single-Binary Enterprise K-Language Kubernetes (KBoot 4-Layer DDD + Native TLS 1.3 + Kiri Runtime)
import os;
import src.interfaces.cli;

fn main() {
    exit(cli::main_cli() as! i32);
}
