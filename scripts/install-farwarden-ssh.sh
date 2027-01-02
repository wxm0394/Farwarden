#!/bin/bash
# Install on the target as root. Reload sshd separately after reviewing configuration.
set -euo pipefail
if [[ $# -lt 2 || $EUID -ne 0 ]]; then
    echo "Usage (as root): $0 DEVICE_ID CA_PUBLIC_KEY_FILE [ALLOWED_MOUNTS] [ALLOWED_SERVICES] [ALLOWED_LOG_PATHS]" >&2
    echo "  ALLOWED_MOUNTS, ALLOWED_SERVICES, ALLOWED_LOG_PATHS are comma-separated lists" >&2
    exit 2
fi
[[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ ]] || { echo 'Invalid device ID' >&2; exit 2; }
mapfile -t ca_lines < "$2"
[[ ${#ca_lines[@]} -eq 1 && ${ca_lines[0]} == 'ssh-ed25519 '* ]] || { echo 'Expected one Ed25519 public key' >&2; exit 2; }
ssh-keygen -lf "$2" >/dev/null
if id fw-readonly &>/dev/null || [[ -e /usr/local/bin/fw-wrapper || -e /etc/ssh/farwarden ]]; then
    echo 'Existing Farwarden setup found. Review and remove the old setup first.' >&2
    exit 1
fi
for legacy in /etc/sudoers.d/farwarden-wrapper /etc/sudoers.d/farwarden-logrotate; do
    [[ ! -e $legacy ]] || { echo "Remove legacy grant: $legacy" >&2; exit 1; }
done
src=$(dirname -- "${BASH_SOURCE[0]}")
config=/etc/ssh/sshd_config
backup=$(mktemp /etc/ssh/.farwarden-sshd.XXXXXXXX)
cp -p -- "$config" "$backup"
install -d -o root -g root -m 0755 /etc/ssh/farwarden
install -o root -g root -m 0644 -- "$2" /etc/ssh/farwarden/ca.pub
printf '%s\n' "$1" > /etc/ssh/farwarden/principals
chown root:root /etc/ssh/farwarden/principals
chmod 0644 /etc/ssh/farwarden/principals
install -o root -g root -m 0755 -- "$src/fw-wrapper" /usr/local/bin/fw-wrapper

# Create root-owned whitelist directory and files for fw-wrapper secondary validation.
install -d -o root -g root -m 0755 /etc/farwarden/whitelist
write_whitelist() {
    local file=$1 list=$2 default_item=$3
    local tmp; tmp=$(mktemp)
    if [[ -n $list ]]; then
        IFS=',' read -ra items <<< "$list"
        for item in "${items[@]}"; do
            item=$(echo "$item" | xargs)
            [[ -n $item ]] && printf '%s\n' "$item" >> "$tmp"
        done
    elif [[ -n $default_item ]]; then
        printf '%s\n' "$default_item" >> "$tmp"
    fi
    install -o root -g root -m 0644 -- "$tmp" "/etc/farwarden/whitelist/$file"
    rm -f "$tmp"
}
write_whitelist disk_usage "${3:-}" "/var"
write_whitelist service_status "${4:-}" "nginx"
write_whitelist tail_logs "${5:-}" "/var/log/nginx/access.log"

useradd --system --no-create-home --home-dir /nonexistent --shell /usr/local/bin/fw-wrapper --password '*' fw-readonly
cat >> "$config" <<'SSH_CONFIG'

# Farwarden: restricted read-only certificate authentication.
Match User fw-readonly
    TrustedUserCAKeys /etc/ssh/farwarden/ca.pub
    AuthorizedPrincipalsFile /etc/ssh/farwarden/principals
    AuthorizedPrincipalsCommand none
    AuthorizedKeysFile none
    AuthorizedKeysCommand none
    PubkeyAuthentication yes
    PubkeyAcceptedAlgorithms ssh-ed25519-cert-v01@openssh.com
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
SSH_CONFIG
if ! /usr/sbin/sshd -t -f "$config"; then
    cp -p -- "$backup" "$config"
    echo "Invalid SSH configuration; original restored from $backup. Account and wrapper were not removed." >&2
    exit 1
fi
printf 'Farwarden SSH configuration validated. Backup: %s\n' "$backup"
echo 'Review effective settings for fw-readonly and reload sshd to activate them.'
