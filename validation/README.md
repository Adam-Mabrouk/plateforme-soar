# Traces réelles

Neuf essais joués le 28 décembre 2026 dans les trois VM. Le nom d'un dossier donne le scénario, la variante, la date et l'heure de début.

| Essai | Cas | Résultat |
| --- | --- | --- |
| `s1-echec-20261228-1641` | Force brute sans succès | IP bloquée, dossier n° 3 clos |
| `s1-succes-20261228-1705` | Mot de passe trouvé | IP bloquée, dossier n° 4 ouvert en gravité haute |
| `s2-malveillant-20261228-1725` | Accord | Deux fichiers en quarantaine, dossier n° 5 clos |
| `s2-benin-20261228-1740` | Fichier sans signalement | Alerte à revoir, aucune action |
| `s2-malveillant-20261228-1741` | Sans réponse | Dossier n° 8 en gravité critique, fichiers intacts |
| `s2-malveillant-20261228-2027` | Refus | Dossier n° 12 clos, fichiers intacts |
| `s3-attaque-20261228-1944` | IA en panne | Avis « indisponible », dossier n° 9 à relire, compte intact |
| `s3-attaque-20261228-2001` | Accord | Avis « malveillant », compte verrouillé, dossier n° 10 clos |
| `s3-legitime-20261228-2022` | Administration ordinaire | Avis « benin », dossier n° 11 à relire, compte utilisable |

## Lire les heures

- Les alertes Wazuh et les exécutions n8n et Tracecat sont en UTC. Le nom des dossiers et les journaux des VM sont à l'heure locale, une heure de plus.
- Dans `s1-echec-20261228-1641`, l'horloge des VM victime et attaquant avançait de 51 minutes. Leurs journaux indiquent 17:32 pour 16:41.
- Dans quatre essais, `victime-reponse.txt` contient aussi des lignes d'un essai précédent : `s1-succes-20261228-1705`, `s2-benin-20261228-1740`, `s2-malveillant-20261228-1741` et `s2-malveillant-20261228-2027`. Le script ne garde maintenant que les lignes de l'essai en cours.

## Ce qui a été modifié

Les mots de passe, clés, jetons et cookies sont remplacés par « *** », et le prénom de l'analyste par « analyste ». `victime-reponse.txt` de `s3-legitime-20261228-2022` a été extrait à nouveau pour retirer les lignes de l'essai précédent, et `thehive-dossier-10.json` pour ajouter le motif de la décision. Rien d'autre n'a changé.

`attaquant.txt` montre le mot de passe du compte `stagiaire`. Il est faible exprès et ne sert que dans ce laboratoire.
