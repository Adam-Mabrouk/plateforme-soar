#!/usr/bin/env python3
"""Mesure les délais de détection et de réponse à partir des traces de validation/.

Usage : mesurer-delais.py
Écrit docs/tableau-de-bord.html et docs/delais-*.svg, puis affiche le tableau en Markdown.

Toutes les heures utilisées viennent de la VM serveur (Wazuh, n8n, Tracecat, TheHive) : une seule horloge.
Les journaux des VM victime et attaquant ne servent pas, car leurs horloges sont décalées.
Un délai absent des traces vaut None et s'affiche « – », jamais 0.
"""
import html
import json
import pathlib
import sys
from datetime import datetime, timezone

RACINE = pathlib.Path(__file__).resolve().parent.parent
PREUVE = {"1": "651", "2": "553", "3": "657"}   # règle Wazuh qui prouve la réponse, par scénario
ECHECS_SSH = ("5503", "5760")


def heure(v):
    """Heure UTC, depuis un texte ISO ou des millisecondes (TheHive)."""
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000, timezone.utc)
    return datetime.fromisoformat(v)


def ecart(debut, fin):
    return (fin - debut).total_seconds() if debut and fin else None


def lire_n8n(fichiers):
    """Jalons du workflow 1 ou 2, dans l'exécution qui a ouvert le dossier ou l'alerte à revoir."""
    for f in fichiers:
        noeuds = json.loads(f.read_text(encoding="utf-8"))["noeuds"]

        def sortie(nom):
            return next(s for s in noeuds[nom][0]["sorties"] if s)[0] if nom in noeuds else None
        dossier = sortie("Ouvrir le dossier TheHive") or sortie("Créer une alerte à revoir")
        if not dossier:
            continue   # alerte suivante du même incident, ajoutée au dossier déjà ouvert
        demande, reponse, decision = sortie("Demander l’accord"), sortie("Attendre la décision"), sortie("Lire la décision")
        attente = noeuds.get("Laisser arriver les alertes liées")
        session = noeuds.get("Ouvrir une session Wazuh")
        return {
            "alerte": sortie("Normaliser l’alerte")["alerte"],
            "dossier": heure(dossier["_createdAt"]),
            "attente_voulue": attente[0]["duree_ms"] / 1000 if attente else None,
            "demande": heure(demande["_createdAt"]) if demande else None,
            # Envoi du formulaire. Sans réponse, c'est l'heure où le délai de 30 minutes a expiré.
            "decision": heure(reponse.get("submittedAt") or decision["le"]) if decision else None,
            "issue": decision["decision"] if decision else None,
            "ordre": "Bloquer l’IP 10 minutes" in noeuds or "Mettre en quarantaine" in noeuds,
            "session": session[0]["duree_ms"] / 1000 if session else None,
            "cibles": [x["fichier"] for x in noeuds["Un ordre par fichier"][0]["sorties"][0]] if "Un ordre par fichier" in noeuds else [],
        }


def lire_tracecat(fichier):
    """Jalons du workflow 3."""
    a = {x["action_ref"]: x for x in json.loads(fichier.read_text(encoding="utf-8"))["actions"]}

    def donnees(ref):
        return a[ref]["action_result"]["data"] if ref in a else None
    demande, tache = donnees("demander_accord"), (donnees("attendre_decision") or [None])[0]
    return {
        "alerte": a["normaliser"]["action_result"]["alerte"],
        "dossier": heure(donnees("ouvrir_dossier")["_createdAt"]),
        "attente_voulue": ecart(heure(a["normaliser"]["close_time"]), heure(a["alertes_proches"]["start_time"])),
        "demande": heure(demande["_createdAt"]) if demande else None,
        "decision": heure(tache["endDate"]) if tache else None,
        "issue": {"Completed": "accord", "Cancel": "refus"}[tache["status"]] if tache else None,
        "ordre": "verrouiller" in a,
        "session": None,
        "cibles": [a["normaliser"]["action_result"]["compte"]],
    }


def mesurer(dossier):
    scenario = dossier.name[1]
    alertes = json.loads((dossier / "alertes-wazuh.json").read_text(encoding="utf-8"))
    n8n = sorted(dossier.glob("n8n-execution-*.json"), key=lambda f: int(f.stem.split("-")[-1]))
    j = lire_n8n(n8n) if n8n else lire_tracecat(dossier / "tracecat-execution-1.json")
    # L'alerte de départ est retrouvée par son identifiant, celui que le workflow a reçu.
    t0 = heure(next(a["timestamp"] for a in alertes if a["id"] == j["alerte"]))

    detection = None
    if scenario == "1":
        # Seul cas mesurable avec une seule horloge : le serveur voit aussi les échecs qui précèdent l'alerte.
        detection = ecart(min(heure(a["timestamp"]) for a in alertes if a["rule"]["id"] in ECHECS_SSH), t0)

    preuve = None
    if j["ordre"]:
        # Seulement après la décision : le nettoyage d'un essai précédent produit aussi des règles 553.
        apres = [a for a in alertes if a["rule"]["id"] == PREUVE[scenario] and heure(a["timestamp"]) > (j["decision"] or t0)]
        if scenario == "2":
            vus = {a["syscheck"]["path"]: heure(a["timestamp"]) for a in reversed(apres)}
            preuve = max(vus[c] for c in j["cibles"]) if set(j["cibles"]) <= set(vus) else None
        else:
            preuve = min((heure(a["timestamp"]) for a in apres), default=None)

    humain, total = ecart(j["demande"], j["decision"]), ecart(t0, preuve)
    connexion = [heure(a["timestamp"]) for a in alertes if a["rule"]["id"] == "40112"]
    return {
        "nom": dossier.name, "scenario": scenario, "detection": detection, "vers_dossier": ecart(t0, j["dossier"]),
        "attente_voulue": j["attente_voulue"], "humain": humain, "issue": j["issue"], "total": total,
        "machine": total - (humain or 0) if total else None,
        "avant": ecart(t0, j["demande"] or preuve) if preuve else None,
        "apres": ecart(j["decision"], preuve), "session": j["session"],
        "exposition": ecart(min(connexion), preuve) if connexion and preuve else None,
    }


# --- Affichage ---

TITRES = {
    "s1-echec": "S1, force brute sans succès", "s1-succes": "S1, mot de passe trouvé", "s2-benin": "S2, fichier sans signalement",
    "s2-malveillant": "S2, fichier malveillant", "s3-attaque": "S3, compte suspect", "s3-legitime": "S3, administration ordinaire"}


def titre(m):
    t = TITRES[m["nom"].rsplit("-", 2)[0]]
    if m["issue"]:
        return f"{t}, {'sans réponse' if m['issue'] == 'délai dépassé' else m['issue']}"
    return t + (", IA en panne" if m["nom"].startswith("s3-attaque") else "")


def duree(s):
    if s is None:
        return "–"
    if s < 100:
        return f"{s:.1f} s".replace(".", ",")
    return f"{round(s) // 60} min {round(s) % 60:02d} s"


def pourquoi(m):
    """Raison de l'absence de délai de réponse."""
    if m["total"]:
        return ""
    if m["issue"] == "refus":
        return "Refus de l'analyste : aucune action lancée"
    if m["issue"]:
        return "Personne n'a répondu en 30 minutes : aucune action lancée"
    return "Aucune action proposée : l'analyste relit"


COLONNES = [("Détection", "detection"), ("Alerte → dossier", "vers_dossier"), ("dont attente voulue", "attente_voulue"),
            ("Attente de l'analyste", "humain"), ("Alerte → preuve", "total"), ("dont temps machine", "machine")]


def markdown(mesures):
    lignes = ["| Essai | " + " | ".join(c for c, _ in COLONNES) + " |", "| --- |" + " ---: |" * len(COLONNES)]
    return "\n".join(lignes + [f"| {titre(m)} | " + " | ".join(duree(m[k]) for _, k in COLONNES) + " |" for m in mesures])


def graphique(description, lignes, series, maximum, pas):
    """Barres horizontales empilées. lignes : (nom, [valeurs]) ; series : (nom, classe de couleur)."""
    gauche, largeur, haut, rang = 270, 470, 44, 34
    bas = haut + rang * len(lignes)
    x = lambda v: gauche + largeur * v / maximum
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 {bas + 30}" class="graphe" role="img" aria-label="{html.escape(description)}">',
         "<style>.graphe{font:13px Arial,Helvetica,sans-serif}.graphe text{fill:var(--encre,#191919)}.graphe .axe{fill:var(--gris,#666);font-size:12px}"
         ".graphe line{stroke:var(--trait,#e3e3e3)}.graphe .a{fill:var(--a,#257de0)}.graphe .b{fill:var(--b,#f47230)}.fond{fill:var(--fond,#fff)}</style>",
         f'<rect class="fond" width="800" height="{bas + 30}"/>']
    lx = gauche
    for nom, classe in series:
        s.append(f'<rect class="{classe}" x="{lx}" y="8" width="12" height="12" rx="3"/><text x="{lx + 18}" y="18">{html.escape(nom)}</text>')
        lx += 40 + 7 * len(nom)
    for v in range(0, maximum + 1, pas):
        s.append(f'<line x1="{x(v)}" x2="{x(v)}" y1="{haut - 6}" y2="{bas}"/><text class="axe" x="{x(v)}" y="{bas + 18}" text-anchor="middle">{v} s</text>')
    for i, (nom, valeurs) in enumerate(lignes):
        y, debut = haut + rang * i + 7, 0
        s.append(f'<text x="{gauche - 12}" y="{y + 14}" text-anchor="end">{html.escape(nom)}</text>')
        parts = [(v, sr) for v, sr in zip(valeurs, series) if v]
        for k, (v, (serie, classe)) in enumerate(parts):
            x1, x2 = x(debut), x(debut + v) - (2 if k < len(parts) - 1 else 0)
            r = 4 if k == len(parts) - 1 else 0   # arrondi seulement au bout de la barre
            s.append(f'<path class="{classe}" d="M{x1:.1f} {y}H{x2 - r:.1f}q{r} 0 {r} {r}V{y + 20 - r}q0 {r} {-r} {r}H{x1:.1f}z">'
                     f"<title>{html.escape(f'{nom} – {serie} : {duree(v)}')}</title></path>")
            debut += v
        s.append(f'<text x="{x(debut) + 8:.1f}" y="{y + 14}">{duree(debut)}</text>')
    return "\n".join(s) + "\n</svg>\n"


def page(mesures, g_reponse, g_dossier):
    def cellules(m):
        return "".join(f"<td>{duree(m[k])}</td>" for _, k in COLONNES)
    repondus = [m for m in mesures if m["total"]]
    auto = [m["total"] for m in repondus if not m["humain"]]
    accord = [m for m in repondus if m["humain"]]
    entre = lambda v: f"{duree(min(v)).removesuffix(' s')} à {duree(max(v))}"
    expose = next(m["exposition"] for m in mesures if m["exposition"])
    lignes = "".join(f'<tr><th scope="row">{html.escape(titre(m))}</th>{cellules(m)}</tr>' for m in mesures)
    absents = "".join(f"<li><b>{html.escape(titre(m))}.</b> {html.escape(pourquoi(m))}.</li>" for m in mesures if not m["total"])
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Temps de réponse SOAR</title>
<style>
:root{{color-scheme:light dark;--fond:light-dark(#fff,#191919);--encre:light-dark(#191919,#efefef);--gris:light-dark(#666,#9c9c9c);--trait:light-dark(#e3e3e3,#383838);--a:light-dark(#257de0,#338ced);--b:light-dark(#f47230,#e76624)}}
:root[data-theme=light]{{color-scheme:light}}:root[data-theme=dark]{{color-scheme:dark}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--fond);color:var(--encre);font:16px/1.5 Arial,Helvetica,sans-serif}}
main{{max-width:1080px;margin:auto;padding:32px 16px 56px}}h1{{font-size:32px;line-height:1.15;margin:0 0 8px}}h2{{font-size:21px;margin:44px 0 6px}}p{{max-width:70ch;margin:0 0 12px}}
.cles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:24px;margin:28px 0 0;padding:20px 0;border-block:1px solid var(--trait)}}.cles b{{display:block;font-size:30px;line-height:1.2}}.cles span{{color:var(--gris);font-size:14px}}
.large{{overflow-x:auto}}svg{{display:block;width:100%;min-width:640px;max-width:900px}}
table{{border-collapse:collapse;width:100%;min-width:820px;font-size:14px}}th,td{{padding:9px 10px;border-bottom:1px solid var(--trait);text-align:right;font-variant-numeric:tabular-nums}}th:first-child{{text-align:left}}tbody th{{font-weight:400}}thead th{{vertical-align:bottom;color:var(--gris)}}li{{margin:6px 0;max-width:75ch}}
</style></head><body><main>
<h1>Du blocage automatique à l'accord humain : combien de temps ?</h1>
<p>{len(mesures)} essais réels du laboratoire, {len(repondus)} avec une réponse exécutée. Un seul essai par cas, donc pas de moyenne.</p>
<div class="cles">
<div><b>{entre(auto)}</b><span>de l'alerte au blocage de l'IP, sans humain (scénario 1)</span></div>
<div><b>{entre([m["machine"] for m in accord])}</b><span>de temps machine quand il faut un accord (scénarios 2 et 3)</span></div>
<div><b>{entre([m["apres"] for m in accord])}</b><span>entre l'accord et la preuve de l'action</span></div>
<div><b>{duree(expose)}</b><span>entre l'alerte de connexion réussie et le blocage (mot de passe trouvé)</span></div>
</div>
<h2>De l'alerte à la preuve de la réponse, temps machine</h2>
<p>L'attente de l'analyste est retirée : {" et ".join(duree(m["humain"]) for m in accord)}. Elle dépend de la personne, pas de la plateforme.</p>
<div class="large">{g_reponse}</div>
<h2>De l'alerte au dossier TheHive</h2>
<p>Les workflows 2 et 3 attendent exprès 20 et 45 secondes, pour réunir les alertes liées avant l'analyse.</p>
<div class="large">{g_dossier}</div>
<h2>Tous les délais</h2>
<div class="large"><table><thead><tr><th>Essai</th>{"".join(f"<th>{html.escape(c)}</th>" for c, _ in COLONNES)}</tr></thead><tbody>{lignes}</tbody></table></div>
<h2>Ce qui n'est pas mesuré, et pourquoi</h2>
<ul><li><b>Détection des scénarios 2 et 3.</b> L'action est datée par la victime et l'alerte par le serveur. Leurs horloges peuvent différer de 3 secondes, et le délai cherché est du même ordre.</li>
<li><b>Détection du scénario 1.</b> Elle part du premier échec SSH vu par Wazuh, pas du lancement de l'attaque. Elle dépend aussi de la vitesse de l'attaquant : la règle 5763 attend plusieurs échecs.</li>{absents}</ul>
</main></body></html>
"""


def main():
    sys.stdout.reconfigure(encoding="utf-8")   # la console Windows ne connaît pas « → »
    mesures = [mesurer(d) for d in sorted((RACINE / "validation").iterdir(), key=lambda d: (d.name[:2], d.name[-13:])) if d.is_dir()]
    repondus = [m for m in mesures if m["total"]]
    g_reponse = graphique("Temps machine de l'alerte à la preuve de la réponse", [(titre(m), [m["avant"], m["apres"]]) for m in repondus],
                          [("Alerte → demande d'accord ou blocage", "a"), ("Accord → preuve", "b")], 100, 20)
    g_dossier = graphique("Temps de l'alerte au dossier TheHive", [(titre(m), [m["vers_dossier"] - (m["attente_voulue"] or 0), m["attente_voulue"]]) for m in mesures],
                          [("Travail du workflow", "a"), ("Attente voulue", "b")], 100, 20)
    docs = RACINE / "docs"
    (docs / "delais-reponse.svg").write_text(g_reponse, encoding="utf-8", newline="\n")
    (docs / "delais-dossier.svg").write_text(g_dossier, encoding="utf-8", newline="\n")
    (docs / "tableau-de-bord.html").write_text(page(mesures, g_reponse, g_dossier), encoding="utf-8", newline="\n")
    print(markdown(mesures))
    for m in mesures:
        for nom, cle in (("après l'accord", "apres"), ("session Wazuh", "session"), ("connexion réussie → blocage", "exposition")):
            if m[cle] is not None:
                print(f"{m['nom']} : {nom}, {duree(m[cle])}")


if __name__ == "__main__":
    main()
