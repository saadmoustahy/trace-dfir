"""Mini-agent DFIR sur des connexions fictives. Python 3.10+."""

import csv
from collections import Counter, defaultdict
from pathlib import Path

DOSSIER = Path(__file__).resolve().parent


def lire(nom):
    with (DOSSIER / nom).open(encoding="utf-8-sig", newline="") as fichier:
        return list(csv.DictReader(fichier))


def observer(evenements):
    # Chaque session du jeu de données concerne un seul appareil.
    echecs = sum(e["resultat"] == "echec" for e in evenements)
    nouveau = int(evenements[0]["appareil"] == "nouveau")
    return echecs, nouveau


def distance(profil, exemple):
    echecs, nouveau = profil
    return abs(echecs - int(exemple["echecs"])) + abs(
        nouveau - int(exemple["nouvel_appareil"])
    )


def classer(profil, exemples):
    # k-NN : les trois exemples les plus proches votent.
    voisins = sorted(exemples, key=lambda e: distance(profil, e))[:3]
    votes = Counter(v["classe"] for v in voisins)
    return votes.most_common(1)[0][0], voisins


def enqueter(evenements):
    print("  Chronologie de la session")
    for e in evenements:
        print(f"    {e['heure']}  {e['resultat']}")
    if evenements[-1]["resultat"] == "succes":
        print("  La session finit par un succès. Vérifier avec le titulaire du compte.")


def main():
    exemples = lire("exemples.csv")
    sessions = defaultdict(list)
    for evenement in lire("connexions.csv"):
        sessions[evenement["session"]].append(evenement)

    for identifiant, evenements in sessions.items():
        evenements.sort(key=lambda e: e["heure"])
        debut = evenements[0]
        profil = observer(evenements)
        decision, voisins = classer(profil, exemples)
        print(f"\nSession {identifiant} | {debut['compte']} | "
              f"{profil[0]} échec(s) | appareil {debut['appareil']}")
        print("  Votes des voisins (échecs, nouvel appareil)")
        for v in voisins:
            print(f"    ({v['echecs']}, {v['nouvel_appareil']}) -> {v['classe']}")
        print(f"  Décision du modèle -> {decision}")
        # Le modèle classe, la règle ci-dessous choisit l'action.
        if decision == "a_verifier":
            enqueter(evenements)


if __name__ == "__main__":
    main()
