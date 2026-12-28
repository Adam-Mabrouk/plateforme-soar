# Installation sur les hôtes

Ces éléments s'installent hors de Docker Compose.

## Poste Windows

- **VMware Workstation 17.5** ou plus récent, avec les réseaux VMnet1 (host-only) et VMnet8 (NAT) d'origine.
- **Client OpenSSH**, fourni avec Windows 11.
- **Ollama**, avec le modèle `qwen3:4b-instruct` (2,5 Go). Il répond sur `127.0.0.1:11434` seulement. Une carte graphique avec 4 Go de mémoire suffit.
- **Place et mémoire :** environ 15 Go de RAM libres pour les trois VM, avec un serveur à 12 Go. Les disques des VM grossissent à l'usage et peuvent atteindre 107 Go au total. Un SSD est préférable.

`vm/creer-vm.ps1` télécharge l'image officielle Ubuntu 24.04, vérifie son empreinte SHA-256, puis crée les VM dans `C:\VM-SOAR`. Autre emplacement : `-Dossier`.

## VM serveur

Docker et Compose viennent des paquets Ubuntu. Le noyau reçoit `vm.max_map_count=262144`, exigé par l'indexeur Wazuh. Détail : `vm/cloud-init/serveur.sh`. `scripts/init-incidents.sh` ajoute 4 Go de swap.

La VM a 8 Go de RAM, ce qui suffit pour Wazuh, TheHive, Cortex et n8n. Tracecat en demande plus : `-Action Memoire -RamServeurMo 12288`, qui redémarre la VM.

`-Action Tracecat` ajoute `/etc/ssh/sshd_config.d/10-soar.conf` (`GatewayPorts clientspecified`). Le tunnel vers Ollama peut ainsi écouter sur `172.17.0.1`, l'adresse que voient les conteneurs.

## VM victime : agent Wazuh

L'agent 4.14.12, la même version que le manager, vient du dépôt officiel de Wazuh. Il surveille :

- `/var/log/auth.log` : connexions SSH, sudo, créations de comptes ;
- `/var/log/audit/audit.log` : événements auditd ;
- `/etc/cron.d` et `/srv/depot` : fichiers créés ou modifiés, en temps réel.

rsyslog y écrit une ligne par échec SSH (`$RepeatedMsgReduction off`). Par défaut, Ubuntu regroupe les lignes identiques, et Wazuh ne compte alors pas assez d'échecs pour lever la règle 5763.

`-Action N8n` y installe le script de quarantaine du workflow 2, `/var/ossec/active-response/bin/soar-quarantaine` (root, 750). Il utilise le Python d'Ubuntu.

`-Action Tracecat` y installe `/etc/audit/rules.d/soar.rules` : lectures de `/etc/shadow` depuis une session, et lancements de `curl`. Les règles Wazuh 100300 et 100311 ne gardent que les lectures par `cat` ou `cp` et les envois.

Détail : `vm/cloud-init/victime.sh`.

## VM attaquant

`hydra`, `sshpass` et `nmap` viennent des paquets Ubuntu.

## Ajouter un paquet plus tard

La victime et l'attaquant n'ont plus Internet. `-Action Connecter` le rend aux deux VM, `-Action Isoler` le retire. Ne jamais jouer un scénario entre les deux.

## Horloges

La victime et l'attaquant n'ont pas d'accès à un serveur de temps. Les actions `Scenario1`, `Scenario2` et `Scenario3` règlent leur horloge sur celle de la VM serveur avant chaque attaque. Les heures de référence des traces sont celles du serveur.
