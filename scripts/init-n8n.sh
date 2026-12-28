#!/usr/bin/env bash
# Prépare n8n : secrets. Relançable sans risque.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "Lance d'abord scripts/init-wazuh.sh."; exit 1; }
. scripts/commun.sh
completer_env
secret N8N_ENCRYPTION_KEY "" 32
# n8n exige une majuscule et un chiffre, l'API Wazuh aussi un symbole.
secret N8N_OWNER_PASSWORD "Sn1" 14
secret WAZUH_SOAR_PASSWORD "Wz1." 14
secret INDEXER_LECTURE_PASSWORD "Wz1." 14
echo "Prêt. Lance : docker compose --env-file .env -f deploy/n8n/docker-compose.yml up -d --wait"
