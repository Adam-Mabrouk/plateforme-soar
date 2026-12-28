#!/usr/bin/env bash
# Prépare TheHive et Cortex : secrets, dossier des analyses, images des analyseurs.
# Relançable sans risque : ce qui existe déjà est conservé.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "Lance d'abord scripts/init-wazuh.sh."; exit 1; }

. scripts/commun.sh

echo "1/4 Variables"
# Un .env créé à la tâche 1 n'a pas encore les variables de la tâche 2.
completer_env
for v in ELASTIC_PASSWORD THEHIVE_ADMIN_PASSWORD THEHIVE_ANALYSTE_PASSWORD CORTEX_ADMIN_PASSWORD; do secret $v "" 16; done
for v in THEHIVE_SECRET CORTEX_SECRET; do secret $v "" 32; done
remplir DOCKER_GID "$(stat -c %g /var/run/docker.sock)"
remplir PROJET "$PWD"

echo "2/4 Dossier des analyses"
mkdir -p deploy/incidents/genere/cortex-jobs
docker run --rm -u 0 --entrypoint chown -v "$PWD/deploy/incidents/genere/cortex-jobs:/d" \
  thehiveproject/cortex:4.2.0 1001:1001 /d

echo "3/4 Images des analyseurs"
grep -o 'cortexneurons/[^"]*' deploy/incidents/config/cortex/analyzers.json | xargs -P 4 -n 1 docker pull -q

echo "4/4 Mémoire de secours"
# Sans swap, un pic de mémoire ferait tuer un conteneur par le noyau.
if [ -z "$(swapon --show --noheadings)" ]; then
  sudo -n sh -c 'fallocate -l 4G /swapfile && chmod 600 /swapfile && mkswap -q /swapfile && swapon /swapfile &&
    echo "/swapfile none swap sw 0 0" >> /etc/fstab && echo vm.swappiness=10 > /etc/sysctl.d/91-swap.conf &&
    sysctl -q -p /etc/sysctl.d/91-swap.conf' || echo "   swap non créé, on continue sans"
else
  echo "   déjà présente"
fi

echo "Prêt. Lance : docker compose --env-file .env -f deploy/incidents/docker-compose.yml up -d --wait"
