# Shared Linux fixtures for upstream suites. Source from the suite runner.
check_native_inputs() {
    local machine
    case "$(uname -m):$(docker version --format '{{.Server.Arch}}')" in
      aarch64:arm64) machine=183 ;;
      x86_64:amd64) machine=62 ;;
      *) echo 'A native matching Docker daemon is required' >&2; exit 1 ;;
    esac
    # Reject accidental emulation of either side of the test.
    python3 - "$machine" "$suite" "$candidate" "$kubectl" <<'CHECK_ELF'
import sys
for binary in sys.argv[2:]:
    with open(binary, "rb") as stream:
        header = stream.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != int(sys.argv[1]):
        raise SystemExit(f"Expected native Linux ELF: {binary}")
CHECK_ELF
}

stage_node_tools() {
    local pair src dest lib sqlite
    for pair in "$@" "/bin/sh:bin/sh" "$(command -v ip):usr/sbin/ip" "$kubectl:bin/kubectl" "$candidate:"; do
        src=${pair%:*}
        dest=${pair#*:}
        if [[ -n "$dest" ]]; then cp -L "$src" "$work/root/$dest"; fi
        while read -r lib; do
            mkdir -p "$work/root$(dirname "$lib")"
            cp -L "$lib" "$work/root$lib"
        done < <(ldd "$src" 2>/dev/null | awk '$2=="=>" && $3~/^\// {print $3} $1~/^\// {print $1}')
    done
    # K loads SQLite lazily, so it does not appear in ldd output.
    sqlite=$(ldconfig -p | awk '$1=="libsqlite3.so.0" && !found {print $NF;found=1}')
    mkdir -p "$work/root$(dirname "$sqlite")"
    cp -L "$sqlite" "$work/root$sqlite"
    # glibc getaddrinfo() dlopens NSS DNS/files modules lazily for OCI registry pulls.
    for nss in libnss_dns.so.2 libnss_files.so.2 libresolv.so.2 libgcc_s.so.1; do
        lib=$(ldconfig -p | awk -v n="$nss" '$1==n && !found {print $NF;found=1}')
        if [[ -n "$lib" ]]; then
            mkdir -p "$work/root$(dirname "$lib")"
            cp -L "$lib" "$work/root$lib"
        fi
    done
    mkdir -p "$work/root/etc"
    printf 'hosts: files dns\n' > "$work/root/etc/nsswitch.conf"
    chmod 1777 "$work/root/tmp"
}
