# Fonctions partagées par les scripts init-*.sh. À charger depuis la racine du projet.
valeur() { grep "^$1=" .env | tail -1 | cut -d= -f2-; }
remplir() { sed -i "s|^$1=.*|$1=$2|" .env; }

# Ajoute à .env les variables apparues dans .env.example depuis la tâche précédente.
completer_env() {
  local ligne
  while IFS= read -r ligne; do
    grep -q "^${ligne%%=*}=" .env || echo "$ligne" >> .env
  done < <(grep -E '^[A-Z0-9_]+=' .env.example)
}

# secret NOM PRÉFIXE OCTETS : crée une valeur aléatoire si la variable est vide.
secret() { [ -n "$(valeur "$1")" ] || remplir "$1" "$2$(openssl rand -hex "$3")"; }
