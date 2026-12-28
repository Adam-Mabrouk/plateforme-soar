#!/bin/bash
# VM serveur : Docker et le réglage noyau exigé par l'indexeur Wazuh.
set -euxo pipefail
echo 'vm.max_map_count=262144' > /etc/sysctl.d/90-soar.conf
sysctl --system
mkdir -p /etc/docker
echo '{"log-driver":"json-file","log-opts":{"max-size":"20m","max-file":"3"}}' > /etc/docker/daemon.json
systemctl restart docker
usermod -aG docker soar
docker compose version
