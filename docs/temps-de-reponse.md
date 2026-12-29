# Temps de détection et de réponse

Mesure ajoutée au cahier des charges. Les délais sont calculés à partir des traces des neuf essais du 28 décembre 2026, dans [validation/](../validation/README.md). Aucun n'est estimé.

La même mesure en une page : [tableau-de-bord.html](tableau-de-bord.html), à télécharger puis ouvrir dans un navigateur.

## Résultats

![Temps machine de l'alerte à la preuve de la réponse, pour les quatre essais avec une réponse](delais-reponse.svg)

![Temps de l'alerte au dossier TheHive, pour les neuf essais](delais-dossier.svg)

| Essai | Détection | Alerte → dossier | dont attente voulue | Attente de l'analyste | Alerte → preuve | dont temps machine |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1, force brute sans succès | 6,7 s | 1,3 s | – | – | 8,8 s | 8,8 s |
| S1, mot de passe trouvé | 6,0 s | 1,7 s | – | – | 10,0 s | 10,0 s |
| S2, fichier malveillant, accord | – | 37,6 s | 20,0 s | 6 min 47 s | 7 min 34 s | 46,5 s |
| S2, fichier sans signalement | – | 30,8 s | 20,0 s | – | – | – |
| S2, fichier malveillant, sans réponse | – | 34,8 s | 20,0 s | 30 min 01 s | – | – |
| S2, fichier malveillant, refus | – | 36,2 s | 20,0 s | 2 min 58 s | – | – |
| S3, compte suspect, IA en panne | – | 58,3 s | 45,0 s | – | – | – |
| S3, compte suspect, accord | – | 60,5 s | 45,0 s | 3 min 57 s | 5 min 14 s | 76,9 s |
| S3, administration ordinaire | – | 61,3 s | 45,0 s | – | – | – |

« – » : délai sans objet ou impossible à calculer. S1, S2 et S3 sont les trois [scénarios](scenarios.md).

## Ce que montrent les mesures

- **L'automatisation complète va vite.** Dans le scénario 1, l'IP est bloquée 8,8 et 10,0 secondes après l'alerte.
- **L'accord humain domine le total.** Dans le scénario 2, l'analyste prend 6 min 47 s sur 7 min 34 s. C'est le prix choisi pour ne pas retirer un fichier utile par erreur.
- **Une partie du temps machine est voulue.** Les workflows 2 et 3 attendent 20 et 45 secondes, pour réunir les alertes liées avant l'analyse.
- **Un attaquant peut entrer avant le blocage.** Avec le mot de passe trouvé, 8,0 secondes passent entre l'alerte de connexion réussie et le blocage. Le dossier reste donc ouvert, avec une tâche de changement de mot de passe.
- **Piste d'amélioration.** Dans le scénario 1, ouvrir la session de l'API Wazuh prend 4,5 et 4,6 secondes, environ la moitié du délai. Garder le jeton d'un appel à l'autre réduirait ce temps.

## Calcul

| Délai | Début | Fin |
| --- | --- | --- |
| Détection, S1 | Premier échec SSH reçu par Wazuh, règle 5503 ou 5760 | Alerte de force brute, règle 5763 |
| Alerte → dossier | Alerte reçue par le workflow | Création du dossier, ou de l'alerte à revoir, dans TheHive |
| Attente de l'analyste | Création de la tâche de décision | Réponse au formulaire (S2), fin de la tâche (S3), ou expiration du délai |
| Alerte → preuve | Alerte reçue par le workflow | Alerte Wazuh qui prouve l'action : 651 (S1), dernière 553 (S2), 657 (S3) |
| Temps machine | | Alerte → preuve, moins l'attente de l'analyste |

- **Une seule horloge.** Wazuh, n8n, Tracecat et TheHive tournent dans la VM `serveur`. Les journaux de la victime et de l'attaquant ne sont pas utilisés : leurs horloges sont décalées, de 51 minutes dans le premier essai.
- **La bonne alerte de départ.** Elle est retrouvée par l'identifiant que le workflow a reçu, pas par son heure.
- **La bonne preuve.** Elle doit suivre la décision. Dans l'essai avec refus, deux règles 553 viennent du nettoyage de l'essai précédent et ne comptent pas.

## Limites

- **Détection des scénarios 2 et 3 : non mesurée.** L'action est datée par la victime et l'alerte par le serveur. `creer-vm.ps1` ne corrige les horloges qu'au-delà de 3 secondes d'écart, et le délai cherché est du même ordre.
- **Pas de délai de réponse sans réponse.** Cinq essais n'ont lancé aucune action : fichier sans signalement, refus, absence de réponse, IA en panne et administration ordinaire.
- **Pas de moyenne.** Chaque cas n'a été joué qu'une fois. Ces valeurs décrivent ces essais, pas une performance garantie.
- **Attente de l'analyste.** Elle a été mesurée pendant des tests, pas dans un vrai centre de sécurité.
- **Preuve et action.** L'heure retenue est celle où le serveur reçoit la preuve. L'action a lieu un peu avant.

## Refaire le calcul

```
python3 scripts/mesurer-delais.py
```

Le script n'a besoin ni des VM ni d'une bibliothèque. Il lit `validation/`, récrit la page et les deux graphiques, puis affiche le tableau.
