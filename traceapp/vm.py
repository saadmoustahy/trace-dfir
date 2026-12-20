"""Examen hors ligne des journaux accessibles par Dissect, sans montage noyau."""
import argparse
import shutil
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from dissect.target import Target
from engine import create, digest, ingest, save, LIMIT

PATTERNS = [
    "var/log/auth.log*", "var/log/secure*", "var/log/syslog*", "var/log/messages*",
    "Windows/System32/winevt/Logs/Security.evtx",
    "Windows/System32/winevt/Logs/System.evtx",
    "Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon*evtx"
]
EXTENSIONS = {".raw",".dd",".img",".vmdk",".vmx",".vhd",".vhdx",".avhdx",
              ".qcow2",".vdi",".ova",".ovf",".vbox"}


def inspect_disk(path, year, offset, root=Path("/evidence"), snapshot=None):
    case = create(year,offset)
    root = root.resolve()
    path = (root/path).resolve()
    if not path.is_relative_to(root) or path.suffix.lower() not in EXTENSIONS or not path.is_file():
        raise ValueError("Indiquer un fichier de disque ou de VM présent dans le dépôt.")
    print("Calcul SHA-256 du fichier sélectionné…")
    if snapshot:
        case["images"].append(dict(name=snapshot.name,size=snapshot.stat().st_size,sha256=digest(snapshot)))
        case["warnings"].append("État VMware identifié par le VMSN. Analyse des journaux du disque associé uniquement.")
    case["images"].append(dict(name=str(path.relative_to(root)),size=path.stat().st_size,sha256=digest(path)))
    case["warnings"].append("Examen ciblé des journaux accessibles. Seul le fichier d’entrée est haché parmi les composants de la VM. Vérifier la chaîne de disques et les volumes attendus.")
    try:
        target = Target.open(path)
        print("Systèmes de fichiers détectés :",len(target.filesystems))
        with TemporaryDirectory() as tmp:
            for idx,fs in enumerate(target.filesystems):
                for pattern in PATTERNS:
                    try:
                        for src in fs.path("/").glob(pattern):
                            if len(case["events"])>=LIMIT or len(case["sources"])>=64:
                                case["warnings"].append("Limite de collecte VM atteinte.")
                                return save(case)
                            label=f"FS{idx} {src}"
                            if src.is_symlink() or not src.is_file() or src.stat().st_size>200_000_000 or src.suffix in (".gz",".xz",".bz2",".zst"):
                                case["warnings"].append("Ignoré (taille, lien ou compression) "+label)
                                continue
                            dest=Path(tmp)/"journal"
                            with src.open("rb") as f, dest.open("wb") as out:
                                shutil.copyfileobj(f,out,1024*1024)
                            ingest(case,dest,label,year,offset)
                    except Exception as exc:
                        case["warnings"].append(f"FS{idx} {pattern} — {type(exc).__name__}")
    except Exception as exc:
        case["warnings"].append(f"Erreur d’ouverture ({type(exc).__name__}). Vérifier le format, les parents et le chiffrement.")
    if not case["events"]:
        case["warnings"].append("Aucune trace exploitable. Résultat non concluant.")
    return save(case)


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("--year",type=int,default=datetime.now(timezone.utc).year)
    parser.add_argument("--offset",type=int,default=0,help="Décalage UTC en minutes")
    args=parser.parse_args()
    if not (1970<=args.year<=2100 and -840<=args.offset<=840):
        parser.error("Année ou décalage hors limites")
    ident=inspect_disk(args.image,args.year,args.offset)
    print("Consulter la couverture de lecture sur http://127.0.0.1:8765/c/"+ident)

