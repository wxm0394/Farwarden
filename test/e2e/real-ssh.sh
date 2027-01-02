#!/bin/bash
# Run only on the disposable, systemd-based real-ssh CI runner.
set -euo pipefail
[[ ${CI:-} = true && $EUID -eq 0 ]] || { echo 'Requires a disposable root CI runner' >&2; exit 1; }
! id fw-readonly &>/dev/null
[[ ! -e /usr/local/bin/fw-wrapper ]]
# sshd StrictModes walks up from every key/principals file and rejects world-writable
# directories, so the fixture root must not live under /tmp (1777 on runners).
w=$(mktemp -d /root/fw-real-ssh.XXXXXX)
# sshd reads AuthorizedPrincipalsFile as the login user (fw-readonly), which cannot
# traverse /root (0700), so principals files go under /etc/ssh instead: traversable,
# not world-writable, same place install-farwarden-ssh.sh puts them in production.
principals_dir=$(mktemp -d /etc/ssh/fw-real-ssh.XXXXXX)
chmod 0755 "$principals_dir"
pids=()
cleanup() {
    local status=$?
    if (( status != 0 )); then
        for log in "$w"/*.log; do [[ ! -f $log ]] || tail -n 60 "$log" >&2; done
    fi
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    userdel fw-readonly 2>/dev/null || true
    rm -f /usr/local/bin/fw-wrapper
    rm -rf /etc/farwarden/whitelist /etc/ssh/farwarden
    if [[ -n ${sshd_backup:-} && -f ${sshd_backup:-} ]]; then
        cp -p -- "$sshd_backup" /etc/ssh/sshd_config
        rm -f "$sshd_backup"
    fi
    rm -rf "$w" "$principals_dir"
}
trap cleanup EXIT
chmod 0711 "$w"
install -d -m 0755 /run/sshd
mkdir "$w/data"
ssh-keygen -q -t ed25519 -N '' -f "$w/ca"
# Use the production installer to set up the host: it creates the whitelist
# files (root-owned, 0644), installs fw-wrapper, and creates the fw-readonly
# user. The test uses its own sshd config and principals files.
install_output=$(bash scripts/install-farwarden-ssh.sh test-device "$w/ca.pub" /var nginx,sshd /var/log/nginx/access.log 2>&1) || {
    echo "$install_output" >&2
    exit 1
}
sshd_backup=$(echo "$install_output" | sed -n 's/.*Backup: //p')
ssh-keygen -q -t ed25519 -N '' -f "$w/probe"
chmod 0600 "$w/ca"
for site in a b; do
    port=2222; principal=test-device
    if [[ $site = b ]]; then port=2223; principal=other-device; fi
    ssh-keygen -q -t ed25519 -N '' -f "$w/host-$site"
    printf '%s\n' "$principal" > "$principals_dir/principals-$site"
    chmod 0644 "$principals_dir/principals-$site" "$w/ca.pub"
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cat "$w/host-$site.pub")" >> "$w/known_hosts"
    cat > "$w/sshd-$site" <<CONFIG
Port $port
ListenAddress 127.0.0.1
HostKey $w/host-$site
PidFile $w/pid-$site
TrustedUserCAKeys $w/ca.pub
AuthorizedPrincipalsFile $principals_dir/principals-$site
AuthorizedKeysFile none
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers fw-readonly
DisableForwarding yes
PermitTTY no
PermitUserRC no
LogLevel VERBOSE
CONFIG
    /usr/sbin/sshd -t -f "$w/sshd-$site"
    /usr/sbin/sshd -D -f "$w/sshd-$site" -E "$w/sshd-$site.log" &
    pids+=("$!")
    for (( i=0; i<50; i++ )); do
        [[ ! -s $w/pid-$site ]] || break
        kill -0 "${pids[-1]}"
        sleep .1
    done
    [[ -s $w/pid-$site ]]
done
cat > "$w/guard.yaml" <<'YAML'
devices:
  - id: test-device
    tier: 1
    allowed_mounts: [/var]
    allowed_services: [nginx, sshd]
    allowed_log_paths: [/var/log/nginx/access.log]
  - id: other-device
    tier: 1
    allowed_mounts: [/var]
    allowed_services: [nginx]
    allowed_log_paths: [/var/log/nginx/access.log]
YAML
chmod 0600 "$w/guard.yaml"
inventory() {
    cat <<YAML
devices:
  - id: test-device
    name: SSH A
    tier: tier1
    address: 127.0.0.1:2222
    ssh_host_key: "$(awk '{print $1, $2}' "$w/host-$1.pub")"
  - id: other-device
    name: SSH B
    tier: tier1
    address: 127.0.0.1:2223
    ssh_host_key: "$(awk '{print $1, $2}' "$w/host-b.pub")"
YAML
}
inventory a > "$w/inventory.yaml"
inventory b > "$w/wrong-key.yaml"
head -c32 /dev/urandom > "$w/approval.key"
chmod 0600 "$w/approval.key"
cargo build --locked --release -p fw-guardd
go build -o "$w/farwarden" ./cmd/farwarden
target/release/farwarden-guardd --socket "$w/guard.sock" --admin-socket "$w/admin.sock" \
    --inventory "$w/guard.yaml" --data-dir "$w/data" --approval-key-file "$w/approval.key" \
    --ssh-ca-key-file "$w/ca" --allowed-uid 0 --admin-uid 0 --allow-same-admin-uid > "$w/guard.log" 2>&1 &
pids+=("$!")
for (( i=0; i<50; i++ )); do
    [[ ! -S $w/guard.sock || ! -S $w/admin.sock ]] || break
    kill -0 "${pids[-1]}"
    sleep .1
done
[[ -S $w/guard.sock && -S $w/admin.sock ]]
fw=(timeout 40 "$w/farwarden" --socket "$w/guard.sock" --admin-socket "$w/admin.sock")
run() { "${fw[@]}" --inventory "$w/inventory.yaml" --runbooks config/runbooks runbook run "$@"; }
assert_output() { local out; out=$("${@:2}"); grep -Fq -- "$1" <<< "$out"; }
assert_failure() {
    local out status=0
    out=$("${@:3}" 2>&1) || status=$?
    if [[ $status != "$1" ]] || ! grep -Fq -- "$2" <<< "$out"; then
        printf 'Expected exit %s and %s, got exit %s:\n%s\n' "$1" "$2" "$status" "$out" >&2
        return 1
    fi
}
# assert_audit greps the guardd SQLite audit log for an execution record with the
# given event_type and phase. The audit DB is append-only and written by guardd.
assert_audit() {
    local event_type=$1 phase=$2
    local rows
    rows=$(sqlite3 "$w/data/audit.db" "SELECT payload FROM audit WHERE event_type='$event_type' AND payload LIKE '%\"phase\":\"$phase\"%'")
    if [[ -z $rows ]]; then
        printf 'Expected audit %s phase %s, found none:\n' "$event_type" "$phase" >&2
        sqlite3 "$w/data/audit.db" "SELECT event_type, payload FROM audit WHERE event_type LIKE 'execution_%'" >&2 || true
        return 1
    fi
}
marker="farwarden-real-ssh-$(cat /proc/sys/kernel/random/uuid)"
printf '%s\n' "$marker" >> /var/log/nginx/access.log
setfacl -m u:fw-readonly:x /var/log/nginx
setfacl -m u:fw-readonly:r /var/log/nginx/access.log
assert_output 'Filesystem' run test-device disk_usage
assert_output 'Id=nginx.service' run test-device service_status
assert_output 'Id=sshd.service' run test-device service_status --target sshd
assert_failure 1 'is not in allowed_services whitelist' "${fw[@]}" --inventory "$w/inventory.yaml" --runbooks config/runbooks runbook run test-device service_status --target forbidden
assert_output "$marker" run test-device tail_logs
# tail_logs output must be explicitly marked as untrusted data.
assert_output 'UNTRUSTED ' run test-device tail_logs
assert_output ' BEGIN]' run test-device tail_logs
assert_output ' END]' run test-device tail_logs
assert_output 'Filesystem' run other-device disk_usage
assert_failure 1 'host key mismatch' "${fw[@]}" --inventory "$w/wrong-key.yaml" --runbooks config/runbooks runbook run test-device disk_usage
# Successful executions must leave execution_success records for both phases.
assert_audit execution_success start
assert_audit execution_success finish
# Audit logs must contain exit status and byte count, but NO raw command output.
assert_no_audit_output() {
    if sqlite3 "$w/data/audit.db" "SELECT payload FROM audit WHERE payload LIKE '%Filesystem%' OR payload LIKE '%nginx.service%' OR payload LIKE '%$marker%'" | grep -q .; then
        printf 'Audit log contains raw command output!\n' >&2
        return 1
    fi
}
assert_no_audit_output
# The failed run (host key mismatch) must still leave an execution_failure record.
assert_audit execution_failure finish

probe() {
    ssh -F /dev/null -p "$1" -i "$w/probe" -o BatchMode=yes -o IdentitiesOnly=yes \
        -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$w/known_hosts" \
        fw-readonly@127.0.0.1 "$2"
}
sign() {
    ssh-keygen -q -s "$w/ca" -I ci-fixture -n "$1" -V "$2" -O clear \
        -O "force-command=$3" "$w/probe.pub"
}
disk='/usr/local/bin/fw-wrapper disk_usage /var'
sign test-device '-10s:+1m' "$disk"
assert_output 'Filesystem' probe 2222 'printf should-not-run'
assert_failure 255 'Permission denied' probe 2223 "$disk"
sign test-device '-2m:-1m' "$disk"
assert_failure 255 'Permission denied' probe 2222 "$disk"
sign test-device '-10s:+1m' '/usr/local/bin/fw-wrapper disk_usage /tmp'
assert_failure 126 'command or parameters not allowed' probe 2222 "$disk"
mkdir "$w/modified-runbooks"
sed 's|"/var"|"/var; unexpected"|' config/runbooks/disk_usage.yaml > "$w/modified-runbooks/disk_usage.yaml"
assert_failure 1 'is not in allowed_mounts whitelist' "${fw[@]}" --inventory "$w/inventory.yaml" --runbooks "$w/modified-runbooks" runbook run test-device disk_usage
assert_output 'killswitch enabled=true' "${fw[@]}" killswitch set true 'real SSH CI'
assert_output 'Filesystem' run test-device disk_usage
assert_output 'Id=nginx.service' run test-device service_status
assert_output "$marker" run test-device tail_logs
assert_output 'UNTRUSTED ' run test-device tail_logs
assert_output ' BEGIN]' run test-device tail_logs
assert_output ' END]' run test-device tail_logs
