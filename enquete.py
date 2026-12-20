"""Créer un dossier de travail distinct pour chaque examen du CSV."""
import csv
import hashlib
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from agent import DOSSIER
from analyse import analyser


def conserver(source):
    instant = datetime.now(timezone.utc)
    contenu = source.read_bytes()
    empreinte = hashlib.sha256(contenu).hexdigest()
    dossier = DOSSIER / "enquetes" / instant.strftime("%Y%m%dT%H%M%S%fZ")
    dossier.mkdir(parents=True, exist_ok=False)
    copie = dossier / "preuve.csv"
    copie.write_bytes(contenu)
    travail = copie.read_bytes()
    if hashlib.sha256(travail).hexdigest() != empreinte:
        raise ValueError("Copie non conforme, analyse interrompue.")
    manifeste = dict(source=source.name, acquisition_utc=instant.isoformat(),
                     octets=len(contenu), sha256=empreinte, copie_verifiee=True)
    (dossier / "manifeste.json").write_text(json.dumps(manifeste, indent=2), encoding="utf-8")
    resultat = analyser(travail)
    (dossier / "analyse.json").write_text(json.dumps(resultat, indent=2, ensure_ascii=False),
                                          encoding="utf-8")
    lecteur = csv.DictReader(io.StringIO(travail.decode("utf-8-sig")))
    lignes = sorted(enumerate(lecteur, 1), key=lambda paire: paire[1]["heure"])
    with (dossier / "chronologie.csv").open("w", newline="", encoding="utf-8") as fichier:
        sortie = csv.DictWriter(fichier, fieldnames=["ordre_source", *lecteur.fieldnames])
        sortie.writeheader()
        for numero, ligne in lignes:
            sortie.writerow(dict(ordre_source=numero, **ligne))
    return dossier


if __name__ == "__main__":
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else DOSSIER / "scenario.csv"
    print(conserver(source))
