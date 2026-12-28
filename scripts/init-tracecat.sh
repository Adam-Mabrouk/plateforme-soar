#!/usr/bin/env bash
# Prépare Tracecat : secrets. Relançable sans risque.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "Lance d'abord scripts/init-wazuh.sh."; exit 1; }
. scripts/commun.sh
completer_env
# Clé Fernet : 32 octets en base64 pour URL. Ne jamais la changer, elle chiffre les identifiants enregistrés.
[ -n "$(valeur TRACECAT_DB_ENCRYPTION_KEY)" ] || remplir TRACECAT_DB_ENCRYPTION_KEY "$(openssl rand -base64 32 | tr '+/' '-_')"
for s in TRACECAT_SERVICE_KEY TRACECAT_SIGNING_SECRET TRACECAT_USER_AUTH_SECRET; do secret "$s" "" 32; done
secret TRACECAT_POSTGRES_PASSWORD "" 16
secret TRACECAT_MINIO_PASSWORD "" 16
secret TRACECAT_ADMIN_PASSWORD "Tc1." 14
echo "Prêt. Lance : docker compose --env-file .env -f deploy/tracecat/docker-compose.yml up -d --wait"
