#!/usr/bin/env bash
# Contrôle de la tâche 1 : une connexion SSH refusée doit devenir une alerte Wazuh.
set -euo pipefail
cd "$(dirname "$0")/.."
DC=(docker compose --env-file .env -f deploy/wazuh/docker-compose.yml)
VICTIME=${1:-victime}   # nom ou adresse de la VM victime
ok() { echo "OK    $1"; }
ko() { echo "ÉCHEC $1"; exit 1; }

essai=0
until "${DC[@]}" exec -T wazuh.manager /var/ossec/bin/agent_control -l | grep -q 'Name: victime,.*Active'; do
  essai=$((essai+1)); [ $essai -lt 24 ] || ko "l'agent « victime » n'est pas actif"
  sleep 5
done
ok "l'agent « victime » est connecté au manager"

# Un nom unique évite de confondre ce test avec un ancien.
INTRUS="intrus$(date +%s)"

REQ='{"size":1,"_source":["timestamp","agent.name","rule.id","rule.level","rule.description","rule.mitre.id","data.srcuser"],"query":{"bool":{"filter":[{"term":{"rule.id":"5710"}},{"term":{"data.srcuser":"'$INTRUS'"}}]}}}'
for _ in $(seq 1 24); do
  # Répété à chaque tour : à sa première connexion, l'agent redémarre et peut manquer un essai.
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "$INTRUS@$VICTIME" true >/dev/null 2>&1 || true
  REP=$("${DC[@]}" exec -T wazuh.indexer bash -c \
    'curl -s --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem -u "admin:$SONDE_PASSWORD" -H "Content-Type: application/json" "https://wazuh.indexer:9200/wazuh-alerts-*/_search" -d "$0"' "$REQ")
  if grep -q '"_source"' <<<"$REP"; then
    ok "l'alerte 5710 est dans l'indexeur :"
    sed 's/.*"_source"://; s/}\]}}$//' <<<"$REP"
    exit 0
  fi
  sleep 5
done
ko "aucune alerte 5710 reçue en 2 minutes"
