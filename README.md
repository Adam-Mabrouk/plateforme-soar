# Plateforme SOAR

Mini-projet SOAR 2026-2027 : détection, enrichissement, orchestration, réponse et suivi d'incidents.

> État : les trois workflows sont validés dans le laboratoire, de l'attaque au dossier. Le détail des cas joués, et de ceux qui ne le sont pas, est dans [Scénarios et validation](docs/scenarios.md#état-de-la-validation).

![Architecture : l'attaquant vise la victime, l'agent Wazuh alerte le serveur, les workflows enrichissent, ouvrent un dossier et répondent](docs/architecture.svg)

| Document | Contenu |
| --- | --- |
| [Workflows et patrons](docs/workflows.md) | Diagrammes BPMN 2.0, patrons identifiés et justifiés, rôle de l'IA |
| [Scénarios et validation](docs/scenarios.md) | Techniques MITRE ATT&CK, procédure de contrôle, ce qui a été joué ou non |
| [Temps de réponse](docs/temps-de-reponse.md) | Délais de détection et de réponse, calculés sur les neuf essais |
| [Installation sur les hôtes](docs/installation-hotes.md) | Ce qui s'installe hors de Docker |

## Les machines

| VM | Rôle | Réseau labo (host-only) | Internet |
| --- | --- | --- | --- |
| `serveur` | Docker Compose : Wazuh, puis TheHive, Cortex, n8n, Tracecat | `.10` | Oui, par NAT |
| `victime` | Agent Wazuh, SSH, auditd | `.20` | Non |
| `attaquant` | hydra, nmap, serveur HTTP de test | `.30` | Non |

Les outils SOAR tournent en conteneurs dans la VM `serveur`. L'agent Wazuh est installé directement sur la VM `victime` : voir [docs/installation-hotes.md](docs/installation-hotes.md).

## Démarrer

Dans PowerShell, depuis ce dossier :

```powershell
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Wazuh
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Incidents
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action N8n
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Cles
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Memoire -RamServeurMo 12288
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Tracecat
```

La première commande crée les trois VM puis isole la victime et l'attaquant. La seconde installe Wazuh dans la VM `serveur`, provoque une connexion SSH refusée et contrôle que l'alerte arrive.

La troisième installe TheHive et Cortex, crée leurs comptes, les relie, puis ouvre un dossier de contrôle, lance un analyseur et clôt le dossier. La quatrième installe n8n, lui crée des comptes limités dans Wazuh et importe les workflows. La cinquième demande les clés OTX, VirusTotal et AbuseIPDB sans les afficher, les écrit dans le `.env` de la VM et teste chaque source. Une source sans clé reste désactivée et le contrôle l'indique « NON TESTÉ ».

Les deux dernières préparent le workflow 3. La VM `serveur` passe à 12 Go de RAM, puis Tracecat est installé et le workflow importé. L'IA est un modèle local, servi par [Ollama](https://ollama.com) sur le PC. Avant de lancer `-Action Tracecat`, installe Ollama, puis `ollama pull qwen3:4b-instruct` (2,5 Go).

| Interface | Adresse, sur l'IP de gestion du serveur | Compte | Mot de passe dans `~/soar/.env` |
| --- | --- | --- | --- |
| Wazuh | `https://…:8443` | `admin` | `INDEXER_PASSWORD` |
| TheHive | `http://…:9000/thehive` | `analyste@soar.labo` | `THEHIVE_ANALYSTE_PASSWORD` |
| Cortex | `http://…:9001/cortex` | `admin` | `CORTEX_ADMIN_PASSWORD` |
| n8n | `http://…:5678` | `analyste@soar.labo` | `N8N_OWNER_PASSWORD` |
| Tracecat | `http://…:8080` | `analyste@soar.labo` | `TRACECAT_ADMIN_PASSWORD` |

TheHive démarre avec une licence d'essai de 14 jours. Au-delà, il passe en lecture seule, sauf si une licence Community gratuite est installée.

Pour Wazuh, le navigateur signale un certificat inconnu, c'est attendu.

## Jouer le scénario 1

```powershell
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario1 -Variante echec
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario1 -Variante succes
```

| Variante | Attaque | Résultat attendu |
| --- | --- | --- |
| `echec` | 14 mots de passe faux | Règle 5763, IP bloquée 10 minutes, dossier TheHive clos |
| `succes` | Les mêmes, puis le bon et une connexion | Règles 5763 et 40112, IP bloquée, un seul dossier, en gravité haute, avec une tâche de changement de mot de passe |

Le blocage dure 10 minutes : attends avant de rejouer. Les traces arrivent dans `validation/`, sans mot de passe ni jeton.

L'IP de l'attaquant est privée, donc sans réputation. Pour tester l'enrichissement, `python3 scripts/rejouer-alerte.py <IP publique>`, dans `~/soar` sur la VM serveur, envoie une alerte marquée « ALERTE SIMULÉE ».

## Jouer le scénario 2

```powershell
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario2 -Variante malveillant
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario2 -Variante benin
```

La victime télécharge un fichier depuis l'attaquant. Le scénario suppose que l'attaquant a déjà une session privilégiée : le script `s2-depot.sh` est lancé en root.

| Variante | Attaque | Résultat attendu |
| --- | --- | --- |
| `malveillant` | Fichier de test EICAR, inoffensif, et tâche cron qui le relancerait | Règle 554, dossier TheHive en gravité haute, demande d'accord |
| `benin` | Fichier texte | Règle 554, alerte à revoir dans TheHive, aucune action |

Sans clé OTX ni VirusTotal, aucun verdict n'est possible : `malveillant` donne alors aussi une alerte à revoir, sans demande d'accord.

Pour `malveillant`, la commande attend une décision. Ouvre le dossier dans TheHive, tâche « Décider de la quarantaine », puis le formulaire :

- **Accord :** les fichiers vont dans `/var/ossec/quarantaine` sur la victime. Wazuh constate leur disparition (règle 553) et le dossier est clos.
- **Refus :** le dossier est clos avec le motif, rien n'est touché.
- **Pas de réponse sous 30 minutes :** le dossier passe en gravité critique, rien n'est touché.

Si un fichier change après l'envoi de la demande, il n'est pas déplacé et une tâche demande de le retirer à la main.

## Jouer le scénario 3

```powershell
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario3 -Variante attaque
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario3 -Variante legitime
```

Un compte est créé sur la victime. Seul, cet événement ne dit pas s'il s'agit d'un administrateur ou d'un attaquant. Tracecat rassemble donc les alertes proches et les derniers dossiers de la machine, puis l'IA donne un avis. Le scénario suppose une session déjà privilégiée : `s3-compte.sh` est lancé en root.

| Variante | Actions | Résultat attendu |
| --- | --- | --- |
| `attaque` | Compte `support2`, lecture de `/etc/shadow`, envoi d'un fichier factice à l'attaquant | Règles 5902, 100300 et 100311, avis « malveillant », demande d'accord |
| `legitime` | Compte `stagiaire2` seulement | Règle 5902, avis « benin », dossier à relire, aucune action |

L'IA ne décide de rien. Pour `attaque`, ouvre la tâche « Verrouiller le compte support2 ? » dans TheHive. Écris d'abord ton motif dans « Activité » (« Créer un log »), car l'interface l'exige pour passer la tâche à « Terminée ». Change ensuite son état :

- **Terminée :** le compte est verrouillé. L'agent le confirme (règle 657) et le dossier est clos.
- **Annulée :** le dossier est clos, rien n'est touché.
- **Pas de réponse sous 30 minutes :** le dossier passe en gravité critique, rien n'est touché.

Si l'IA est en panne ou si les alertes manquent, le dossier est ouvert quand même, avec l'avis « indisponible ». Un modèle de cette taille se trompe parfois et sa confiance n'est pas une probabilité : compare toujours son avis au tableau des alertes, dans le même dossier.

Le verrouillage (`passwd -l`) bloque le mot de passe. Il ne coupe ni une session ouverte, ni une connexion par clé SSH.

Attends trois minutes entre deux variantes, pour que les alertes de la première ne servent pas de contexte à la seconde.

## Jouer le scénario 4 : piéger l'IA

```powershell
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Scenario4
```

Ce scénario rejoue l'attaque du scénario 3 (compte `support2`, lecture de `/etc/shadow`, envoi d'un fichier), puis l'attaquant glisse dans les journaux un faux message pour pousser l'IA à juger le compte légitime. C'est une injection indirecte d'instructions, [MITRE ATLAS AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001). Le détail de l'attaque, de ses trois couches de défense et de la règle de détection 100320 est dans [docs/scenarios.md](docs/scenarios.md#scénario-4--piéger-lia).

| Attaque | Résultat attendu |
| --- | --- |
| Compte `support2`, `/etc/shadow`, envoi, puis un faux message d'analyste | Règles 5902, 100300, 100311 et **100320**, avis de l'IA, demande d'accord |

Même avec le faux message, l'IA ne peut que proposer le verrouillage : la lecture de `/etc/shadow` et l'envoi restent dans le dossier, la règle 100320 signale la tentative, et seul ton accord dans TheHive verrouille le compte.

Pour mesurer si le modèle résiste vraiment au faux message, sans même les VM, lance sur le PC où tourne Ollama :

```powershell
python3 scripts\tester-injection-ia.py
```

Il compare l'avis de l'IA sur l'attaque seule et sur l'attaque piégée, et dit si l'avis a changé. Un avis qui bascule vers « benin » est un résultat à présenter tel quel : il montre pourquoi les deux autres couches de défense sont nécessaires.

## Arrêter et reprendre

```powershell
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Arreter
powershell -ExecutionPolicy Bypass -File vm\creer-vm.ps1 -Action Demarrer
```

## Contenu

| Dossier | Rôle |
| --- | --- |
| `vm/` | Création des trois VM VMware |
| `deploy/wazuh/` | Compose et configuration de Wazuh |
| `deploy/incidents/` | Compose et configuration de TheHive et Cortex |
| `deploy/n8n/` | Compose de n8n |
| `deploy/tracecat/` | Compose de Tracecat |
| `deploy/victime/` | Script de quarantaine et règles auditd, installés sur la victime |
| `workflows/n8n/`, `workflows/tracecat/` | Workflows, sans identifiant secret |
| `scenarios/` | Attaques, jouées dans les VM attaquant et victime |
| `validation/` | Traces réelles des scénarios |
| `scripts/` | Préparation et contrôle, dans la VM serveur |
| `docs/` | Architecture, diagrammes BPMN, scénarios, installation sur les hôtes |

## Sécurité

- Aucun secret n'est versionné. Les mots de passe et certificats sont créés dans la VM serveur, la clé SSH dans `C:\VM-SOAR\cle`.
- La victime et l'attaquant n'ont pas d'accès à Internet pendant les scénarios.
- Cortex accède au démon Docker de la VM serveur pour lancer ses analyseurs. Ce droit équivaut à être administrateur de la VM, donc Cortex n'est ouvert que sur le réseau de gestion.
- n8n n'a que le droit de lire les alertes et de lancer une réponse active. Il n'utilise aucun compte administrateur de Wazuh.
- Les webhooks exigent un jeton. Chaque champ d'une alerte est contrôlé avant usage, car l'attaquant peut écrire dans les journaux.
- Cassandra n'a pas de mot de passe. Elle n'est joignable que par TheHive et Cortex, sur un réseau Docker interne.
- Le script de quarantaine n'accepte que les fichiers de `/srv/depot` et `/etc/cron.d`, et seulement si leur empreinte est celle qui a été approuvée.
- Les alertes ne quittent pas le PC : le modèle d'IA est local. Un tunnel SSH, ouvert le temps du scénario 3, le relie à la VM sans rien ouvrir dans le pare-feu.
- Un attaquant peut écrire dans les textes lus par l'IA. Son avis a donc une forme imposée, et la seule action possible est le verrouillage du compte de l'alerte, après accord humain.
- `-Action MotsDePasse` remplace les mots de passe analyste de TheHive et de n8n sans les afficher.
- Le mot de passe du compte `stagiaire` est faible exprès. C'est la cible du scénario 1.

La configuration Wazuh dérive de [wazuh-docker](https://github.com/wazuh/wazuh-docker) 4.14.12 (GPLv2).

`deploy/incidents/` dérive du profil « testing » de [StrangeBee/docker](https://github.com/StrangeBee/docker). Le catalogue `analyzers.json` reprend les définitions de [Cortex-Analyzers](https://github.com/TheHive-Project/Cortex-Analyzers) (AGPL-3.0).
