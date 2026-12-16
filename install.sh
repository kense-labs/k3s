#!/bin/sh
# Install the bundled Linux K binary. Never download or substitute a Go server.
set -eu
umask 022
die() { echo "k3s: $*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || die "Linux required"
[ "$#" -le 1 ] && [ "${1:-server}" = server ] || die "usage: sh install.sh [server]"
bin=${INSTALL_K3S_BIN_DIR:-/usr/local/bin}
case "$bin" in /*) ;; *) die "absolute binary directory required";; esac
if [ "${INSTALL_K3S_SKIP_DOWNLOAD:-}" = binary ]; then
    [ -x "$bin/k3s" ] && [ -f "$bin/k3s" ] || die "missing preinstalled k3s"
else
    src=$(dirname "$0")/k3s
    [ -f "$src" ] && [ -x "$src" ] || die "extract install.sh beside the Linux k3s executable"
    "$src" --version | grep -F 'krun Runtime' >/dev/null || die "expected a K release with embedded krun"
    mkdir -p "$bin"
    # Publish without replacing an existing installation or following a symlink.
    tmp=$(mktemp "$bin/.k3s.XXXXXXXX")
    trap 'rm -f "$tmp"' EXIT
    install -m 0755 "$src" "$tmp"
    [ ! -e "$bin/k3s" ] && [ ! -L "$bin/k3s" ] || die "existing $bin/k3s"
fi

setup_policy() {
    [ -r /etc/os-release ] || return 1
    . /etc/os-release
    case "$ID" in
        sles|sle-micro|sl-micro|sle-micro-rancher)
            family=slemicro ;;
        opensuse-leap|opensuse-microos)
            family=microos ;;
        almalinux|rhel|rocky|centos)
            case "${VERSION_ID%%.*}" in
                8) family=centos/8 ;;
                9|10) family=centos/9 ;;
                *) return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
    case "$family" in
        centos/*) repos=/etc/yum.repos.d ;;
        *) repos=/etc/zypp/repos.d ;;
    esac
    echo "Finding available k3s-selinux versions"
    url=https://rpm.rancher.io/k3s/stable/common/$family/noarch
    repo=$repos/rancher-k3s-common.repo
    mkdir -p "$repos" || return 1
    file=$(mktemp "$repos/.k3s.XXXXXXXX") || return 1
    cat >"$file" <<REPO
[rancher-k3s-common-stable]
name=Rancher K3s Common (stable)
baseurl=$url
enabled=1
# The upstream repo publishes unsigned metadata and signed RPMs.
repo_gpgcheck=0
gpgcheck=1
gpgkey=https://rpm.rancher.io/public.key
REPO
    chmod 0644 "$file" && (ln -T "$file" "$repo" 2>/dev/null || cmp -s "$file" "$repo") || {
        rm -f "$file"
        return 1
    }
    rm -f "$file"
    case "$family" in
        centos/*) dnf -y install k3s-selinux ;;
        *) mkdir -p /var/lib/rpm-state && zypper --non-interactive --gpg-auto-import-keys install -y k3s-selinux ;;
    esac
}

if [ "${INSTALL_K3S_SKIP_SELINUX_RPM:-false}" = true ] || [ ! -d /usr/share/selinux ]; then
    echo "Skipping installation of SELinux RPM"
elif ! setup_policy; then
    [ "${INSTALL_K3S_SELINUX_WARN:-false}" = true ] || die "SELinux policy installation failed"
    echo "Warning: SELinux policy installation failed" >&2
fi
if [ "${INSTALL_K3S_SKIP_DOWNLOAD:-}" != binary ]; then
    ln -T "$tmp" "$bin/k3s" || die "cannot publish $bin/k3s"
fi
echo "Installed $bin/k3s. Start manually with $bin/k3s server --data-dir /var/lib/k3s-k"
