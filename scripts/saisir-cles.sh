#!/usr/bin/env bash
# Demande les clés des sources de renseignement sans les afficher, puis active les analyseurs.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "Colle chaque clé puis Entrée. Rien ne s'affiche, c'est normal. Entrée seule : garder l'actuelle."
# nom de la variable : longueur attendue : source
for c in "OTX_API_KEY:64:AlienVault OTX" "VIRUSTOTAL_API_KEY:64:VirusTotal" "ABUSEIPDB_API_KEY:80:AbuseIPDB"; do
  IFS=: read -r nom longueur source <<<"$c"
  while read -rsp "$source : " cle; do
    echo
    cle=$(tr -d '[:space:]' <<<"$cle")
    if [ -z "$cle" ]; then break; fi
    # Rien ne s'affiche à la saisie : une clé collée deux fois passerait inaperçue.
    if [[ "$cle" =~ ^[A-Za-z0-9]+$ ]] && [ "${#cle}" -eq "$longueur" ]; then
      sed -i "s/^$nom=.*/$nom=$cle/" .env
      echo "   enregistrée"
      break
    fi
    echo "   ${#cle} caractères reçus, $longueur attendus. Colle la clé une seule fois."
  done
done
python3 scripts/configurer-incidents.py
python3 scripts/verifier-incidents.py
