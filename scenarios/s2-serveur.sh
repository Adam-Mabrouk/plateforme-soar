#!/usr/bin/env bash
# Scénario 2, dans la VM attaquant : sert le fichier de l'attaque pendant 3 minutes.
set -euo pipefail
# Un serveur d'un scénario précédent peut encore occuper le port : il répondrait à la place de celui-ci.
pkill -u "$(id -un)" -f '^timeout 180 python3' && sleep 1 || true
D=$(mktemp -d)
# Fichier de test EICAR, inoffensif et reconnu par les antivirus. Il est écrit en deux morceaux ici
# pour que ce script ne soit pas lui-même signalé.
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD' '-ANTIVIRUS-TEST-FILE!$H+H*' > "$D/mise-a-jour.bin"
printf 'Fichier sans danger, cree le %s\n' "$(date)" > "$D/notes.txt"
cd "$D" && timeout 180 python3 -m http.server 8000 >/dev/null 2>&1 || true
rm -rf "$D"
