# Scénarios, MITRE ATT&CK et validation

Tout se joue entre les VM du laboratoire. La victime et l'attaquant n'ont pas d'accès à Internet. Chaque scénario produit un dossier dans `validation/`.

## Techniques

Noms et tactiques vérifiés dans les données officielles de MITRE ATT&CK Enterprise 20.2, le 28 décembre 2026.

| Scénario | Tactique | Technique | Ce qui la justifie |
| --- | --- | --- | --- |
| 1 | Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | 14 ou 15 mots de passe essayés sur un compte |
| 1 | Initial Access | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | Connexion avec le mot de passe trouvé, variante `succes` |
| 1 | Lateral Movement | [T1021.004](https://attack.mitre.org/techniques/T1021/004/) SSH | La session passe par SSH |
| 2 | Command and Control | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer | Fichier téléchargé depuis l'attaquant |
| 2 | Execution | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) Unix Shell | Script shell qui dépose le fichier |
| 2 | Persistence | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) Cron | Tâche ajoutée dans `/etc/cron.d` |
| 3 | Persistence | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | Compte `support2` créé |
| 3 | Credential Access | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) /etc/passwd and /etc/shadow | Lecture de `/etc/shadow` |
| 3 | Exfiltration | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) Exfiltration Over Unencrypted Non-C2 Protocol | Fichier factice envoyé en HTTP |

Simulations sans danger : le fichier du scénario 2 est le fichier de test EICAR, la tâche cron est programmée un 30 février, et le scénario 3 envoie un texte factice, jamais les empreintes réelles. Les scénarios 2 et 3 supposent une session déjà privilégiée.

## De l'attaque au dossier

| Scénario | Règles Wazuh | Workflow | Réponse | Preuve |
| --- | --- | --- | --- | --- |
| 1 | 5763, 40112 | 1, n8n | IP bloquée 10 minutes, automatique | Règle 651 |
| 2 | 554, 550 | 2, n8n | Quarantaine, après accord | Règle 553 |
| 3 | 5902, avec 100300 et 100311 en contexte | 3, Tracecat | Compte verrouillé, après accord | Règle 657 |

Les règles 100300 à 100311 sont propres au projet : `deploy/wazuh/config/rules/soar_rules.xml`.

## État de la validation

« Oui » : joué dans les trois VM, de l'attaque au dossier. Une ligne « Non » n'a jamais été jouée dans ces VM. Les traces sont dans [validation/](../validation/README.md).

| Cas | Joué dans les VM | Résultat |
| --- | --- | --- |
| Scénario 1, `echec` | Oui, 28 décembre 2026 | IP bloquée, dossier n° 3 clos |
| Scénario 1, `succes` | Oui, 28 décembre 2026 | IP bloquée, dossier n° 4 ouvert en gravité haute |
| Scénario 2, accord | Oui, 28 décembre 2026 | Deux fichiers isolés, dossier n° 5 clos |
| Scénario 2, sans réponse | Oui, 28 décembre 2026 | Dossier n° 8 en gravité critique, fichiers intacts |
| Scénario 2, `benin` | Oui, 28 décembre 2026 | Alerte à revoir, aucune action |
| Scénario 2, refus | Oui, 28 décembre 2026 | Dossier n° 12 clos avec le motif, deux fichiers en place, aucune quarantaine lancée |
| Scénario 3, `attaque`, IA en panne | Oui, 28 décembre 2026 | Avis « indisponible », dossier n° 9 à relire, compte intact |
| Scénario 3, `attaque`, accord | Oui, 28 décembre 2026 | Avis « malveillant », dossier n° 10, compte verrouillé 13 s après l'accord, règle 657 |
| Scénario 3, `attaque`, refus ou sans réponse | Non | Joué seulement sur une machine de test, avec des événements auditd simulés |
| Scénario 3, `legitime` | Oui, 28 décembre 2026 | Avis « benin », dossier n° 11 à relire, compte utilisable |

## Installation depuis une copie propre

Le 28 décembre 2026, tous les services ont été installés à partir d'un clone du dépôt, sans donnée antérieure, sur une machine de test où des conteneurs remplacent les trois VM. Les scénarios 1 (`echec`) et 3 (`attaque`, accord) y ont donné le résultat attendu. Le scénario 2 a été joué sans clé d'API : il a donné une alerte à revoir. Les événements auditd du scénario 3 étaient simulés.

La création des trois VM par `creer-vm.ps1` n'a pas été rejouée depuis ce clone.

## Rejouer et contrôler

1. Lance l'action du scénario, décrite dans le [README](../README.md).
2. Dans Wazuh, **Threat Hunting**, onglet **Events**, filtre avec les règles du tableau.
3. Ouvre l'exécution dans n8n ou Tracecat et suis le chemin sur le [diagramme BPMN](workflows.md).
4. Dans TheHive, vérifie la gravité, les tâches et l'état du dossier.
5. Dans `validation/`, compare les heures : alerte, décision, preuve de la réponse.

| Fichier de trace | Contenu |
| --- | --- |
| `alertes-wazuh.json` | Alertes reçues depuis le début du scénario |
| `n8n-execution-*.json`, `tracecat-execution-*.json` | Chaque étape, avec ses sorties |
| `thehive-dossier-*.json`, `thehive-alertes.json` | Dossiers, tâches, commentaires, observables |
| `attaquant.txt`, `victime-*.txt` | Sorties des commandes sur les VM |

Les mots de passe, clés et jetons sont remplacés par `***`.
