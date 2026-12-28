#!/bin/bash
# VM attaquant : les outils viennent des paquets Ubuntu.
set -euxo pipefail
systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer || true
hydra -h | head -1 || true
command -v hydra sshpass nmap python3
