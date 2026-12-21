"""Seul ce processus sans réseau lit les images depuis le dépôt."""
import json
import re
import time
from pathlib import Path
from engine import ROOT
from vm import EXTENSIONS, inspect_disk
from captures import FORMATS, CaptureError, inspect_capture

depot = Path("/evidence")
disks = Path("/disks")


def snapshot_info(path):
    """Ne résoudre que les noms simples dans le dépôt ou les disques liés en lecture seule."""
    with path.open("rb") as f:
        data = f.read(1024*1024)
    names = re.findall(rb'(?i)(?:scsi|sata|ide|nvme)\d+:\d+\.fileName\s*=\s*"([^"\x00\r\n]{1,512}\.vmdk)"',data)
    refs = sorted({name.decode("utf8","replace").replace("\\","/").split("/")[-1] for name in names})
    if len(refs)!=1:
        return "Sélectionner le VMDK correspondant dans le dépôt (référence absente ou plusieurs disques).",None
    for folder in (path.parent,disks):
        target=folder/refs[0]
        if target.is_file() and not target.is_symlink():
            return f"Disque associé · {refs[0]} · lecture seule",target
    return f"Disque manquant · {refs[0]}. Ajouter ce VMDK et sa chaîne de parents.",None


def publish(path, data):
    tmp = path.with_suffix(".part")
    tmp.write_text(json.dumps(data),encoding="utf8")
    tmp.replace(path)


def cycle():
    images = []
    captures = {key:[] for key in FORMATS}
    snapshots = {}
    targets = {}
    for p in depot.rglob("*"):
        for mode,extensions in FORMATS.items():
            if p.suffix.lower() in extensions and not p.is_symlink() and p.is_file():
                captures[mode].append(str(p.relative_to(depot)))
        if p.suffix.lower()==".vmsn" and not p.is_symlink() and p.is_file():
            key=str(p.relative_to(depot))
            try:
                snapshots[key],target=snapshot_info(p)
            except OSError:
                snapshots[key]="Métadonnées VMware illisibles."
                continue
            if target:
                images.append(key)
                targets[key]=(p,target)
        if p.suffix.lower() in EXTENSIONS and not p.is_symlink() and p.is_file():
            images.append(str(p.relative_to(depot)))
    publish(ROOT/"captures.list",captures)
    publish(ROOT/"snapshots.list",snapshots)
    publish(ROOT/"inventory.list",sorted(images))
    for job in sorted(ROOT.glob("*.request")):
        active = job.with_suffix(".running")
        job.replace(active)
        try:
            args = json.loads(active.read_text())
            mode=args.get("mode")
            if mode in FORMATS and args["image"] in captures[mode]:
                path=depot/args["image"]
                if path.is_symlink() or not path.resolve(strict=True).is_relative_to(depot.resolve()):
                    raise CaptureError("Cette capture est inaccessible.")
                ident=inspect_capture(path,mode,args["system"])
            elif mode or args["image"] not in images:
                raise ValueError()
            elif args["image"] in targets:
                snapshot,target=targets[args["image"]]
                root=disks if target.parent==disks else depot
                ident=inspect_disk(target,args["year"],args["offset"],root,snapshot)
            else:
                ident = inspect_disk(args["image"],args["year"],args["offset"])
            publish(job.with_suffix(".done"),dict(id=ident))
        except CaptureError as exc:
            publish(job.with_suffix(".done"),dict(error=str(exc)))
        except Exception as exc:
            publish(job.with_suffix(".done"),dict(error=type(exc).__name__))
        active.unlink()


if __name__=="__main__":
    for old in ROOT.glob("*.running"):
        publish(old.with_suffix(".done"),dict(error="Analyse interrompue, relancer la collecte."))
        old.unlink()
    while True:
        try:
            cycle()
        except OSError as exc:
            print(type(exc).__name__)
        time.sleep(4)

