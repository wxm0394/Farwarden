#!/bin/bash

# Farwarden SSH Read-Only Execution Setup Script
# Installs the fw-readonly user, configures SSH CA authentication,
# and sets up the wrapper script for parameter validation.

# Usage:
#   sudo ./install-farwarden-ssh.sh

set -euo pipefail

# Configuration
FW_USER="fw-readonly"
FW_HOME="/home/${FW_USER}"
FW_WRAPPER="/usr/local/bin/fw-wrapper"
FW_LOG="/var/log/farwarden-wrapper.log"

# 1. Create the fw-readonly user
if ! id "${FW_USER}" &>/dev/null; then
    useradd --system --shell /bin/false --home-dir "${FW_HOME}" "${FW_USER}"
    echo "Created user ${FW_USER}"
fi

# 2. Configure SSH CA authentication
SSHD_CONFIG="/etc/ssh/sshd_config"

# Backup existing config
cp "${SSHD_CONFIG}" "${SSHD_CONFIG}.bak"

# Add CA configuration
cat >> "${SSHD_CONFIG}" <<EOF

# Farwarden SSH CA Configuration
TrustedUserCAKeys /etc/ssh/farwarden_ca.pub
AuthorizedPrincipalsFile /etc/ssh/farwarden_principals
EOF

# 3. Create the wrapper script
cat > "${FW_WRAPPER}" <<'EOF'
#!/bin/bash

# Farwarden Read-Only Command Wrapper
# Validates parameters and executes read-only commands

set -euo pipefail

# Whitelisted commands and parameters
declare -A WHITELIST=(
    ["disk_usage"]="path"
    ["service_status"]="service"
    ["tail_logs"]="unit|path"
)

# Log file
LOG_FILE="/var/log/farwarden-wrapper.log"

# Log function
log() {
    echo "[$(date +"%Y-%m-%d %H:%M:%S")] $1" >> "${LOG_FILE}"
}

# Validate and execute command
main() {
    local action="$1"
    shift

    # Check if action is whitelisted
    if [[ -z "${WHITELIST[${action}]}" ]]; then
        log "ERROR: Unknown action ${action}"
        exit 1
    fi

    # Validate parameters
    local param_pattern="${WHITELIST[${action}]}"
    for param in "$@"; do
        if ! [[ "${param}" =~ ^${param_pattern}$ ]]; then
            log "ERROR: Invalid parameter ${param} for action ${action}"
            exit 1
        fi
    done

    # Execute command
    case "${action}" in
        "disk_usage")
            df -h "$1"
            ;;
        "service_status")
            systemctl status "$1"
            ;;
        "tail_logs")
            journalctl -u "$1" -n 50 --no-pager
            ;;
        *)
            log "ERROR: Unknown action ${action}"
            exit 1
            ;;
    esac
}

# Main execution
main "$@"
EOF

# Make wrapper executable
chmod 755 "${FW_WRAPPER}"

# 4. Create the principals file
cat > "/etc/ssh/farwarden_principals" <<EOF
# Farwarden Authorized Principals
# Format: <device_id> <user>
EOF

# 5. Set permissions
chmod 644 "/etc/ssh/farwarden_principals"
chmod 644 "/etc/ssh/farwarden_ca.pub"
chown root:root "/etc/ssh/farwarden_ca.pub"
chown root:root "/etc/ssh/farwarden_principals"

# 6. Restart SSH service
systemctl restart sshd

# 7. Create log file
touch "${FW_LOG}"
chmod 640 "${FW_LOG}"
chown "${FW_USER}":root "${FW_LOG}"

# 8. Create CA public key placeholder
# In production, this would be the actual CA public key
# from the guardd configuration
cat > "/etc/ssh/farwarden_ca.pub" <<EOF
# Farwarden SSH CA Public Key
# Replace this with the actual CA public key from guardd
EOF

# 9. Create inventory entry documentation
cat > "${FW_HOME}/README.txt" <<EOF
# Farwarden SSH Host Key Registration
#
# To enable SSH execution for this device, add the following to
# the guardd inventory YAML:
#
# devices:
#   - id: <device_id>
#     tier: <tier>
#     ssh_host_key: "$(ssh-keyscan -t rsa <device_address> 2>/dev/null | head -1)"
#
# Replace <device_id> with the device ID from the inventory,
# <tier> with the device tier (0, 1, or 2), and <device_address>
# with the address of this machine.
EOF

# 10. Set permissions on user home
chown -R "${FW_USER}":root "${FW_HOME}"
chmod 750 "${FW_HOME}"

# 11. Create sudoers entry for package updates
cat > "/etc/sudoers.d/farwarden-wrapper" <<EOF
# Allow fw-readonly to run package updates
${FW_USER} ALL=(root) NOPASSWD: /usr/bin/apt-get update, /usr/bin/apt-get upgrade -y
EOF

# 12. Create sudoers entry for log rotation
cat > "/etc/sudoers.d/farwarden-logrotate" <<EOF
# Allow fw-readonly to rotate logs
${FW_USER} ALL=(root) NOPASSWD: /usr/sbin/logrotate /etc/logrotate.conf
EOF

echo "Farwarden SSH read-only execution setup complete."
echo "1. Replace the placeholder in /etc/ssh/farwarden_ca.pub with the actual CA public key"
echo "2. Add the device's SSH host key to the guardd inventory"
echo "3. Restart the farwarden-gateway service to enable SSH execution"