"""Validation et corrélation des événements d'une journée."""
import csv
import hashlib
import io
import ipaddress
import re
from collections import defaultdict

from agent import classer, distance, lire, observer

COLONNES = {"heure", "session", "compte", "appareil", "resultat"}


def regrouper(contenu):
    lecteur = csv.DictReader(io.StringIO(contenu.decode("utf-8-sig")), strict=True)
    noms = lecteur.fieldnames or []
    if len(noms) != len(set(noms)) or set(noms) not in (COLONNES, COLONNES | {"ip"}):
        raise ValueError("Colonnes attendues : heure,session,compte,appareil,resultat et éventuellement ip.")
    groupes = defaultdict(list)
    for i, e in enumerate(lecteur, 1):
        erreur = f"Ligne {lecteur.line_num} "
        if i > 5000:
            raise ValueError("Maximum de 5 000 événements.")
        if None in e or any(not v or not v.strip() or len(v) > 80 or not v.isprintable()
                            for v in e.values()):
            raise ValueError(erreur + "— champ vide, trop long ou invalide.")
        if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", e["heure"]):
            raise ValueError(erreur + "— heure attendue au format HH:MM.")
        if e["appareil"] not in ("connu", "nouveau") or e["resultat"] not in ("echec", "succes"):
            raise ValueError(erreur + "— appareil ou résultat inconnu.")
        if "ip" in e:
            try:
                e["ip"] = str(ipaddress.ip_address(e["ip"]))
            except ValueError:
                raise ValueError(erreur + "— adresse IP invalide.") from None
        groupe = groupes[e["session"]]
        if groupe and any(e.get(k) != groupe[0].get(k) for k in ("compte", "appareil", "ip")):
            raise ValueError(erreur + "— le compte, l’appareil et l’IP doivent rester fixes par session.")
        groupe.append(e)
    if not groupes:
        raise ValueError("Aucun événement.")
    return groupes


def analyser(contenu):
    groupes = regrouper(contenu)
    exemples = lire("exemples.csv")
    # La règle IP complète le vote KNN en reliant plusieurs sessions.
    comptes = defaultdict(set)
    for groupe in groupes.values():
        for e in groupe:
            if e.get("ip") and e["resultat"] == "echec":
                comptes[e["ip"]].add(e["compte"])

    sessions = []
    for groupe in groupes.values():
        groupe.sort(key=lambda e: e["heure"])
        debut = groupe[0]
        profil = observer(groupe)
        vote, voisins = classer(profil, exemples)
        nombre = len(comptes[debut.get("ip")])
        motifs = []
        if vote == "a_verifier":
            motifs.append("Vote KNN à vérifier")
        if nombre >= 3:
            motifs.append(f"Échecs sur {nombre} comptes depuis la même IP")
        succes = any(e["resultat"] == "succes" for e in groupe)
        priorite = "Haute" if motifs and succes else "À vérifier" if motifs else "Habituel"
        sessions.append(dict(
            id=debut["session"], compte=debut["compte"], ip=debut.get("ip", ""),
            profil=profil, vote=vote, motifs=motifs, priorite=priorite,
            voisins=[dict(v, distance=distance(profil, v)) for v in voisins],
            evenements=[dict(heure=e["heure"], resultat=e["resultat"]) for e in groupe],
        ))
    sessions.sort(key=lambda s: (["Haute", "À vérifier", "Habituel"].index(s["priorite"]),
                                 s["evenements"][0]["heure"]))
    return dict(sha256=hashlib.sha256(contenu).hexdigest(), sessions=sessions)
