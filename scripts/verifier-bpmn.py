#!/usr/bin/env python3
"""Compare chaque diagramme BPMN au workflow installé : mêmes étapes, mêmes enchaînements.

Workflows n8n : un élément du diagramme porte le nom exact du nœud.
Workflow Tracecat : un élément porte comme identifiant la référence (ref) de l'action.
Les passerelles de fusion, les événements de début et de fin n'existent qu'en BPMN : ils sont traversés.
"""
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

RACINE = pathlib.Path(__file__).resolve().parent.parent
N = "{http://www.omg.org/spec/BPMN/20100524/MODEL}"


def diagramme(fichier, cle):
    """Étapes nommées, et liens entre elles une fois les éléments purement BPMN traversés."""
    processus = ET.parse(fichier).getroot().find(N + "process")
    noms, suite, hote = {}, {}, {}
    for e in processus:
        if e.tag == N + "sequenceFlow":
            suite.setdefault(e.get("sourceRef"), []).append(e.get("targetRef"))
        elif e.get("id") and e.tag not in (N + "textAnnotation", N + "association"):
            noms[e.get("id")] = cle(e)
            if e.tag == N + "boundaryEvent":
                hote[e.get("id")] = e.get("attachedToRef")

    def atteints(i, vus=()):
        for j in suite.get(i, []):
            if noms[j]:
                yield noms[j]
            elif j not in vus:
                yield from atteints(j, (*vus, j))
    liens = {(noms[i], b) for i in noms if noms[i] for b in atteints(i)}
    liens |= {(noms[h], b) for i, h in hote.items() for b in atteints(i)}
    return {n for n in noms.values() if n}, liens


def n8n(fichier):
    w = json.loads(fichier.read_text())
    w = w[0] if isinstance(w, list) else w
    liens = {(a, x["node"]) for a, s in w["connections"].items() for b in s["main"] for x in b or []}
    return {n["name"] for n in w["nodes"]}, liens


def tracecat(fichier):
    # Lecture limitée à ref et depends_on, pour ne dépendre d'aucune bibliothèque.
    refs, liens = set(), set()
    for bloc in re.split(r"\n    - ref: ", fichier.read_text())[1:]:
        ref = bloc.split("\n", 1)[0].strip()
        refs.add(ref)
        m = re.search(r"\n      depends_on: \[(.*?)\]", bloc)
        liens |= {(d.strip().removesuffix(".error"), ref) for d in m[1].split(",")} if m else set()
    return refs, liens


def main():
    echec = False
    for nom in ("1-force-brute-ssh", "2-fichier-malveillant", "3-compte-suspect"):
        bpmn = RACINE / f"docs/bpmn/{nom}.bpmn"
        if nom[0] == "3":
            etapes, liens = tracecat(RACINE / f"workflows/tracecat/{nom}.yml")
            vues, traces = diagramme(bpmn, lambda e: e.get("id") if e.get("id") in etapes else None)
            # attendre_decision réunit la passerelle, le message et le délai de 30 minutes.
            traces = {("attendre_decision" if a == "demander_accord" and b == "escalader" else a, b) for a, b in traces}
        else:
            etapes, liens = n8n(RACINE / f"workflows/n8n/{nom}.json")
            vues, traces = diagramme(bpmn, lambda e: e.get("name") if e.get("name") in etapes else None)
        ecarts = [("étape absente du diagramme", x) for x in etapes - vues]
        ecarts += [("lien absent du diagramme", x) for x in liens - traces] + [("lien absent du workflow", x) for x in traces - liens]
        print(f"{'ÉCART' if ecarts else 'OK   '} {nom} : {len(etapes)} étapes, {len(liens)} liens")
        for quoi, x in sorted(ecarts, key=str):
            print("     ", quoi, ":", x)
        echec |= bool(ecarts)
    sys.exit(echec)


if __name__ == "__main__":
    main()
