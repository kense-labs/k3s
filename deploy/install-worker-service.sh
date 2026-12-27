#!/bin/sh
# Install or update a reproducible K3s worker systemd unit.
#
# The deployment contract requires an explicit, stable kubelet relay port. The
# generated EnvironmentFile keeps secrets out of the unit while the checked-in
# unit keeps the complete agent command line reviewable.
set -eu
umask 077

usage() {
    cat >&2 <<'USAGE'
usage: install-worker-service.sh --server URL[,URL...] --token TOKEN \
  --node NAME --node-ip IP[,IP...] --kubelet-port PORT [options]

Options:
  --ca-cert PATH       CA certificate (default DATA_DIR/tls/server-ca.crt)
  --data-dir PATH      worker state directory (default /var/lib/k3s-worker)
  --binary PATH        k3s executable to install (default /usr/local/bin/k3s)
  --sqlite-lib PATH    libsqlite3.so to install beside k3s (required for K builds)
  --unit NAME          systemd unit name (default k3s-worker.service)
  --help               show this help

Set K3S_DEPLOY_ROOT to render into a staging root without touching systemd.
USAGE
    exit 2
}

die() {
    echo "k3s worker deploy: $*" >&2
    exit 1
}

is_safe_value() {
    # Values are written to systemd's EnvironmentFile and expanded in ExecStart.
    # Reject whitespace, quotes, shell metacharacters and newlines.
    case "$1" in
        ""|*[!A-Za-z0-9._:/,+@%=-]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_absolute_path() {
    case "$1" in
        /*) return 0 ;;
        *) return 1 ;;
    esac
}

server=""
token=""
node=""
node_ip=""
kubelet_port=""
ca_cert=""
data_dir="/var/lib/k3s-worker"
binary="/usr/local/bin/k3s"
sqlite_lib=""
unit_name="k3s-worker.service"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --server) [ "$#" -ge 2 ] || usage; server=$2; shift 2 ;;
        --token) [ "$#" -ge 2 ] || usage; token=$2; shift 2 ;;
        --node) [ "$#" -ge 2 ] || usage; node=$2; shift 2 ;;
        --node-ip) [ "$#" -ge 2 ] || usage; node_ip=$2; shift 2 ;;
        --kubelet-port) [ "$#" -ge 2 ] || usage; kubelet_port=$2; shift 2 ;;
        --ca-cert) [ "$#" -ge 2 ] || usage; ca_cert=$2; shift 2 ;;
        --data-dir) [ "$#" -ge 2 ] || usage; data_dir=$2; shift 2 ;;
        --binary) [ "$#" -ge 2 ] || usage; binary=$2; shift 2 ;;
        --sqlite-lib) [ "$#" -ge 2 ] || usage; sqlite_lib=$2; shift 2 ;;
        --unit) [ "$#" -ge 2 ] || usage; unit_name=$2; shift 2 ;;
        --help) usage ;;
        *) usage ;;
    esac
done

[ -n "$server" ] || die "--server is required"
[ -n "$token" ] || die "--token is required"
[ -n "$node" ] || die "--node is required"
[ -n "$node_ip" ] || die "--node-ip is required"
[ -n "$kubelet_port" ] || die "--kubelet-port is required"
[ -n "$ca_cert" ] || ca_cert="$data_dir/tls/server-ca.crt"

for value_name in server token node node_ip ca_cert data_dir binary unit_name; do
    eval "value=\${$value_name}"
    is_safe_value "$value" || die "$value_name contains unsupported characters"
done
is_absolute_path "$ca_cert" || die "--ca-cert must be an absolute path"
is_absolute_path "$data_dir" || die "--data-dir must be an absolute path"
is_absolute_path "$binary" || die "--binary must be an absolute path"
[ -z "$sqlite_lib" ] || is_absolute_path "$sqlite_lib" || die "--sqlite-lib must be an absolute path"
case "$unit_name" in
    *.service) ;;
    *) die "--unit must end in .service" ;;
esac
case "$kubelet_port" in
    *[!0-9]*|"") die "--kubelet-port must be an integer in 1..65535" ;;
esac
[ "$kubelet_port" -ge 1 ] 2>/dev/null && [ "$kubelet_port" -le 65535 ] 2>/dev/null || die "--kubelet-port must be an integer in 1..65535"

if [ -z "$sqlite_lib" ]; then
    for candidate in /usr/lib/x86_64-linux-gnu/libsqlite3.so /usr/lib/x86_64-linux-gnu/libsqlite3.so.0; do
        if [ -f "$candidate" ]; then
            sqlite_lib=$candidate
            break
        fi
    done
fi
[ -n "$sqlite_lib" ] || die "--sqlite-lib is required when libsqlite3 is not installed"

deploy_root=${K3S_DEPLOY_ROOT:-}
if [ -n "$deploy_root" ]; then
    is_absolute_path "$deploy_root" || die "K3S_DEPLOY_ROOT must be absolute"
    systemd_dir="$deploy_root/etc/systemd/system"
    env_dir="$deploy_root/etc/default"
    binary_dest="$deploy_root/usr/local/bin/k3s"
    library_dir="$deploy_root/usr/local/lib/k3s"
    env_file="$env_dir/k3s-worker"
    unit_file="$systemd_dir/$unit_name"
    data_dir_dest="$deploy_root$data_dir"
else
    [ "$(id -u)" -eq 0 ] || die "must run as root"
    systemd_dir=/etc/systemd/system
    env_dir=/etc/default
    binary_dest=/usr/local/bin/k3s
    library_dir=/usr/local/lib/k3s
    env_file=$env_dir/k3s-worker
    unit_file=$systemd_dir/$unit_name
    data_dir_dest=$data_dir
fi

if [ -n "$sqlite_lib" ]; then
    [ -f "$sqlite_lib" ] || die "sqlite library not found at $sqlite_lib"
    mkdir -p "$library_dir"
    sqlite_tmp="$library_dir/libsqlite3.so.tmp.$$"
    trap 'rm -f "$sqlite_tmp"' EXIT HUP INT TERM
    install -m 0644 "$sqlite_lib" "$sqlite_tmp"
    mv -f "$sqlite_tmp" "$library_dir/libsqlite3.so"
fi

if [ "$binary" != "/usr/local/bin/k3s" ] || [ ! -x "$binary_dest" ]; then
    [ -f "$binary" ] || die "k3s binary not found at $binary"
    [ -x "$binary" ] || die "k3s binary is not executable: $binary"
    mkdir -p "$(dirname "$binary_dest")"
    binary_tmp="$binary_dest.tmp.$$"
    trap 'rm -f "$binary_tmp"' EXIT HUP INT TERM
    install -m 0755 "$binary" "$binary_tmp"
    mv -f "$binary_tmp" "$binary_dest"
fi

mkdir -p "$systemd_dir" "$env_dir" "$data_dir_dest"
env_tmp="$env_file.tmp.$$"
unit_tmp="$unit_file.tmp.$$"
trap 'rm -f "$env_tmp" "$unit_tmp"' EXIT HUP INT TERM
cat >"$env_tmp" <<EOF_ENV
K3S_SERVER=$server
K3S_CA_CERT=$ca_cert
K3S_TOKEN=$token
K3S_NODE=$node
K3S_NODE_IP=$node_ip
K3S_KUBELET_PORT=$kubelet_port
K3S_DATA_DIR=$data_dir
K3S_LIBRARY_DIR=/usr/local/lib/k3s
EOF_ENV
chmod 0600 "$env_tmp"
mv -f "$env_tmp" "$env_file"

template_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
[ -r "$template_dir/k3s-worker.service" ] || die "missing k3s-worker.service template"
install -m 0644 "$template_dir/k3s-worker.service" "$unit_tmp"
mv -f "$unit_tmp" "$unit_file"

if [ -z "$deploy_root" ]; then
    command -v systemctl >/dev/null 2>&1 || die "systemctl is required"
    systemctl daemon-reload
    systemctl enable --now "$unit_name"
fi

echo "installed $unit_name with --kubelet-port $kubelet_port"
