#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# fwbull Uninstallation Script
# ==============================================================================

PURGE=false
ASSUME_YES=false

show_help() {
    cat <<EOF
Usage: sudo bash scripts/uninstall.sh [OPTIONS]

Uninstall fwbull firewall, systemd service, shell completions, and man pages.

Options:
  --purge       Remove all configuration files (/etc/fwbull) and data (/var/lib/fwbull)
  -y, --yes     Automatic yes to prompts (run non-interactively)
  -h, --help    Display this help message and exit

EOF
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)
            PURGE=true
            shift
            ;;
        -y|--yes)
            ASSUME_YES=true
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            echo "[-] Error: Unknown option: $1" >&2
            show_help >&2
            exit 1
            ;;
    esac
done

echo "========================================="
echo "      Uninstalling fwbull Firewall       "
echo "========================================="

# 1. Check Root Privileges
if [[ $EUID -ne 0 ]]; then
   echo "[-] Error: This script must be run as root." >&2
   exit 1
fi

# 2. Stop and Disable Systemd Service
if command -v systemctl &>/dev/null; then
    if systemctl is-active --quiet fwbull 2>/dev/null || systemctl is-enabled --quiet fwbull 2>/dev/null; then
        echo "[*] Stopping and disabling fwbull systemd service..."
        systemctl disable --now fwbull 2>/dev/null || true
        echo "[+] Service stopped and disabled."
    fi
fi

# 3. Stop Firewall and Flush Ruleset
echo "[*] Flushing firewall rules and removing nftables table..."
if [[ -x /usr/local/sbin/fwbull ]]; then
    /usr/local/sbin/fwbull stop 2>/dev/null || true
elif command -v fwbull &>/dev/null; then
    fwbull stop 2>/dev/null || true
fi

if command -v nft &>/dev/null; then
    nft delete table inet fwbull 2>/dev/null || true
fi
echo "[+] Firewall rules flushed."

# 4. Remove Systemd Service Unit
if [[ -f /etc/systemd/system/fwbull.service ]]; then
    echo "[*] Removing /etc/systemd/system/fwbull.service..."
    rm -f /etc/systemd/system/fwbull.service
    if command -v systemctl &>/dev/null; then
        systemctl daemon-reload 2>/dev/null || true
        systemctl reset-failed 2>/dev/null || true
    fi
    echo "[+] Systemd unit removed."
fi

# 5. Remove Binaries
if [[ -f /usr/local/sbin/fwbull ]]; then
    echo "[*] Removing binary /usr/local/sbin/fwbull..."
    rm -f /usr/local/sbin/fwbull
    echo "[+] Binary removed."
fi
if [[ -f /usr/local/sbin/fwbulltop ]]; then
    echo "[*] Removing binary /usr/local/sbin/fwbulltop..."
    rm -f /usr/local/sbin/fwbulltop
    echo "[+] fwbulltop removed."
fi

# 6. Remove Shell Completions
echo "[*] Removing shell autocompletions..."
rm -f /usr/share/bash-completion/completions/fwbull \
      /usr/share/zsh/site-functions/_fwbull \
      /usr/local/share/zsh/site-functions/_fwbull \
      /usr/share/fish/vendor_completions.d/fwbull.fish
echo "[+] Shell autocompletions removed."

# 7. Remove Man Pages
echo "[*] Removing man pages..."
rm -f /usr/share/man/man8/fwbull.8 \
      /usr/share/man/man5/fwbull.toml.5
if command -v mandb &>/dev/null; then
    mandb -q 2>/dev/null || true
fi
echo "[+] Man pages removed."

# 8. Handle Configuration and Runtime Data
if [[ "$PURGE" == true ]]; then
    echo "[*] Purging configuration (/etc/fwbull) and data (/var/lib/fwbull)..."
    rm -rf /etc/fwbull /var/lib/fwbull
    echo "[+] Configuration and data purged."
else
    if [[ "$ASSUME_YES" == false && -t 0 ]]; then
        echo ""
        read -r -p "Do you want to delete configuration (/etc/fwbull) and data (/var/lib/fwbull)? [y/N]: " CONFIRM_PURGE || CONFIRM_PURGE="n"
        if [[ "$CONFIRM_PURGE" =~ ^[Yy]$ ]]; then
            echo "[*] Removing /etc/fwbull and /var/lib/fwbull..."
            rm -rf /etc/fwbull /var/lib/fwbull
            echo "[+] Configuration and data removed."
        else
            echo "[i] Configuration (/etc/fwbull) and data (/var/lib/fwbull) preserved."
        fi
    else
        echo "[i] Configuration (/etc/fwbull) and data (/var/lib/fwbull) preserved (use --purge to remove)."
    fi
fi

echo "========================================="
echo "   fwbull uninstallation completed! 🧹   "
echo "========================================="
