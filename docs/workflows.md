# Workflows et patrons

Les noms des patrons viennent du catalogue [Workflow Patterns](http://www.workflowpatterns.com/patterns/control/), perspective contrôle (WCP).

| Patron | 1, force brute | 2, fichier | 3, compte suspect | Pourquoi ici |
| --- | --- | --- | --- | --- |
| WCP-1 Séquence | Oui | Oui | Oui | L'alerte est contrôlée avant tout usage, car l'attaquant peut écrire dans les journaux |
| WCP-2 Séparation parallèle | Oui | Oui | Oui | Les sources sont indépendantes : les interroger ensemble fait gagner du temps |
| WCP-3 Synchronisation | Oui | Oui | Oui | Le verdict a besoin de toutes les réponses |
| WCP-4 Choix exclusif | Oui | Oui | Oui | Un seul chemin convient à chaque cas |
| WCP-5 Fusion simple | Oui | | | IP privée ou publique, la suite est la même |
| WCP-14 Instances multiples, nombre connu à l'exécution | | Oui | | Le nombre de fichiers varie d'une attaque à l'autre |
| WCP-16 Choix différé | | Oui | Oui | La réponse de l'analyste ou la fin du délai, la première des deux, décide de la suite |
| WCP-21 Boucle structurée | Oui | | | La réponse de l'agent peut tarder : six contrôles au plus, à 5 secondes d'intervalle |

Les deux workflows n8n couvrent à eux seuls les huit patrons.

## Workflow 1 : bloquer une force brute SSH

Outil : n8n. Fichiers : [export](../workflows/n8n/1-force-brute-ssh.json), [BPMN](bpmn/1-force-brute-ssh.bpmn).

![Diagramme BPMN du workflow 1](bpmn/1-force-brute-ssh.svg)

Le blocage est automatique parce qu'il est temporaire et réversible. S'il y a eu une connexion réussie, bloquer l'adresse ne suffit pas : le dossier reste ouvert avec une tâche.

## Workflow 2 : isoler un fichier malveillant

Outil : n8n. Fichiers : [export](../workflows/n8n/2-fichier-malveillant.json), [BPMN](bpmn/2-fichier-malveillant.bpmn).

![Diagramme BPMN du workflow 2](bpmn/2-fichier-malveillant.svg)

Retirer un fichier utile peut casser un service. L'analyste donne donc son accord par un formulaire, ouvert depuis TheHive.

## Workflow 3 : analyser un compte suspect avec une IA

Outil : Tracecat. Fichiers : [définition](../workflows/tracecat/3-compte-suspect.yml), [BPMN](bpmn/3-compte-suspect.bpmn).

![Diagramme BPMN du workflow 3](bpmn/3-compte-suspect.svg)

**Pourquoi une IA ici ?** La création d'un compte est un événement ambigu : aucune règle fixe ne dit si elle vient d'un administrateur ou d'un attaquant. Il faut lire les alertes voisines et résumer ce qu'elles racontent. C'est une aide à l'analyse, pas une décision.

**Contrôle humain.** L'IA peut seulement proposer le verrouillage du compte cité par l'alerte. Rien n'est fait sans l'accord de l'analyste dans TheHive. L'avis est signalé comme généré par IA et placé au-dessus du tableau des vraies alertes.

**Limites.** Le modèle est petit et se trompe parfois. Pendant les essais, il a attribué à un compte légitime une attaque antérieure à sa création. Le workflow trie donc lui-même les alertes avant et après la création. Si l'IA ne répond pas ou si l'alerte de départ manque dans la collecte, l'avis est « indisponible ».

**Accord par TheHive.** Les validations intégrées à Tracecat sont réservées à son édition Enterprise. Le workflow interroge donc une tâche TheHive toutes les 10 secondes, pendant 30 minutes. L'événement « Tâche terminée ou annulée » du diagramme représente cette attente.

## Contrôler les diagrammes

`python3 scripts/verifier-bpmn.py` compare les étapes et les liens de chaque diagramme à ceux du workflow versionné. Il liste les écarts et finit en erreur s'il y en a. Les passerelles de fusion, les débuts et les fins n'existent que dans le BPMN.
