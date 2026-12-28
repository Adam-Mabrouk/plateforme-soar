#!/usr/bin/env bash
# Prépare la pile Wazuh : mots de passe, certificats, empreintes, réseaux.
# Relançable sans risque : ce qui existe déjà est conservé.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=wazuh/wazuh-indexer:4.14.12
MANAGER=wazuh/wazuh-manager:4.14.12
. scripts/commun.sh
GENERE="$PWD/deploy/wazuh/genere"
OUTILS=/usr/share/wazuh-indexer/plugins/opensearch-security/tools

echo "1/5 Mots de passe"
if [ ! -f .env ]; then
  umask 077
  cp .env.example .env
  for v in INDEXER_PASSWORD DASHBOARD_PASSWORD WAZUH_API_PASSWORD; do
    # Aléatoire, avec majuscule, minuscule, chiffre et symbole comme l'exige l'API Wazuh.
    sed -i "s/^$v=.*/$v=Wz1.$(openssl rand -hex 14)/" .env
  done
  for c in LABO_IP:labo GESTION_IP:nat; do
    ip=$(ip -4 -o addr show dev "${c#*:}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
    if [ -n "$ip" ]; then sed -i "s/^${c%%:*}=.*/${c%%:*}=$ip/" .env; else echo "   Carte ${c#*:} absente : renseigne ${c%%:*} dans .env"; fi
  done
  echo "   .env créé"
else
  echo "   .env déjà présent, conservé"
fi
completer_env
secret SOAR_WEBHOOK_TOKEN "" 32
set -a; . ./.env; set +a
[ -n "$LABO_IP" ] && [ -n "$GESTION_IP" ] || { echo "Renseigne LABO_IP et GESTION_IP dans .env, puis relance."; exit 1; }
mkdir -p "$GENERE"

echo "2/5 Certificats TLS"
if [ ! -d "$GENERE/certs" ]; then
  # L'outil officiel est dans l'image de l'indexeur ; openssl, dans celle du manager.
  docker run --rm --entrypoint cat "$IMAGE" "$OUTILS/wazuh-certs-tool.sh" > "$GENERE/certs-tool.sh"
  docker run --rm -u 0 --entrypoint bash \
    -v "$GENERE:/sortie" -v "$PWD/deploy/wazuh/config/certs.yml:/certs.yml:ro" "$MANAGER" -c '
      set -e
      mkdir -p /tmp/c && cp /sortie/certs-tool.sh /tmp/c/ && cp /certs.yml /tmp/c/config.yml && cd /tmp/c && bash certs-tool.sh -A
      cp -r wazuh-certificates /sortie/certs && cd /sortie/certs
      cp root-ca.pem root-ca-manager.pem
      chown 1000:1000 * && chown 999:999 root-ca-manager.pem wazuh.manager*.pem
      chmod 400 * && chmod 755 .'
  rm -f "$GENERE/certs-tool.sh"
else
  echo "   déjà présents, conservés"
fi

echo "3/5 Empreintes des mots de passe de l'indexeur"
empreinte() {
  docker run --rm --entrypoint bash -e P="$1" -e JAVA_HOME=/usr/share/wazuh-indexer/jdk "$IMAGE" \
    -c "bash $OUTILS/hash.sh -p \"\$P\"" 2>/dev/null | grep '^\$2' | tail -1
}
if [ ! -f "$GENERE/internal_users.yml" ]; then
  H1=$(empreinte "$INDEXER_PASSWORD"); H2=$(empreinte "$DASHBOARD_PASSWORD")
  [ -n "$H1" ] && [ -n "$H2" ] || { echo "Échec du calcul des empreintes"; exit 1; }
  sed -e "s|__HASH_INDEXER__|$H1|" -e "s|__HASH_DASHBOARD__|$H2|" \
    deploy/wazuh/config/internal_users.yml.modele > "$GENERE/internal_users.yml"
  chmod 644 "$GENERE/internal_users.yml"
else
  echo "   déjà calculées, conservées"
fi

echo "4/5 Envoi des alertes vers les workflows"
# Copiés au démarrage dans /var/ossec par l'image du manager.
mkdir -p "$GENERE/montage/integrations" "$GENERE/montage/etc"
install -m 755 deploy/wazuh/config/integrations/custom-soar "$GENERE/montage/integrations/custom-soar"
printf '%s' "$SOAR_WEBHOOK_TOKEN" > "$GENERE/montage/etc/soar_webhook_token"
chmod 644 "$GENERE/montage/etc/soar_webhook_token"

echo "5/5 Réseau Docker"
docker network inspect soar-gestion >/dev/null 2>&1 || docker network create soar-gestion >/dev/null

echo "Prêt. Lance : docker compose --env-file .env -f deploy/wazuh/docker-compose.yml up -d"
