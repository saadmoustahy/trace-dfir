"""Rapprochement des installations de services, sans lecture de fichiers de la machine d'analyse."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime
import re

RANK = {"Critique":0, "Haute":1, "Moyenne":2, "Faible":3}
BIN = re.compile(r'(?i)^"?(.+?\.(?:exe|sys|com|bat|cmd|ps1|dll))"?(?=\s|$)')


def binary(value):
    match = BIN.match(value.strip())
    return match[1][:1024] if match else ""


def norm(value):
    return value.strip().replace("/", "\\").casefold().removeprefix("\\??\\")


def decorate(e, code, channel, fields, sid):
    e.update(code=code,channel=channel[:120])
    if e["kind"] == "Service installé":
        raw = fields.get("ImagePath") or fields.get("ServiceFileName","")
        path = binary(raw)
        e["service"] = dict(
            name=fields.get("ServiceName","")[:256],
            path=path, args=bool(path and raw.strip().strip('"') != path),
            account=(fields.get("AccountName") or fields.get("ServiceAccount",""))[:160],
            mode=(fields.get("StartType") or fields.get("ServiceStartType",""))[:100],
            type=fields.get("ServiceType","")[:100],
            actor=fields.get("SubjectUserName","")[:120],sid=(fields.get("SubjectUserSid") or sid)[:160])
        e["user"]=e["service"]["actor"]
    elif e["kind"]=="Processus créé":
        e["image"]=(fields.get("NewProcessName") or fields.get("Image",""))[:1024]
    elif e["kind"] in ("Détection Defender","Action Defender"):
        e["image"]=fields.get("Path","").strip().removeprefix("file:_")[:1024]
        e["threat"]=fields.get("Threat Name","")[:160]
    elif code in ("7036","7040") and channel=="System":
        e["service_state"]=fields.get("param1","")[:256]
        e["detail"]+=" · "+" · ".join(fields.get(k,"")[:100] for k in ("param1","param2","param3"))
    return e


def matches(events):
    """Index des chemins exacts, sur le même hôte. Dix minutes avant et après."""
    index=defaultdict(list)
    for i,e in enumerate(events):
        host=e["host"].casefold()
        if not host:
            continue
        for category,value in (("path",e.get("image")),("state",e.get("service_state")),
                               ("service",e.get("service",{}).get("name"))):
            if value:
                index[host,category,norm(value)].append((datetime.fromisoformat(e["time"]).timestamp(),i))
    return index


def assess(events,i,index):
    e=events[i]
    s=e["service"]
    path=norm(s["path"])
    host=e["host"].casefold()
    ts=datetime.fromisoformat(e["time"]).timestamp()
    links=[]
    detected=executed=False
    for category,key in (("path",path),("state",norm(s["name"])),("service",norm(s["name"]))):
        group=index.get((host,category,key),[])
        lo=bisect_left(group,(ts-600,-1))
        hi=bisect_right(group,(ts+600,len(events)))
        # Borner les parcours dans les journaux comportant des milliers de répétitions.
        if hi-lo>500:
            links.append((i,"Plus de 500 événements associés. Corrélation partielle."))
        for _,j in group[lo:min(hi,lo+500)]:
            other=events[j]
            if i==j:
                continue
            if category=="service":
                if e["code"]==other["code"] or not path or norm(other["service"]["path"])!=path:
                    continue
                label="Installation également journalisée"
                if other["service"]["actor"]:
                    label+=" · compte "+other["service"]["actor"]
            elif category=="state":
                label=other["detail"]
            else:
                detected |= other["kind"]=="Détection Defender"
                executed |= other["kind"]=="Processus créé"
                label=other["kind"]+" · "+other.get("threat","")
            if len(links)<12 or other["kind"]=="Détection Defender" and len(links)<15:
                links.append((j,f"#{j+1} · {other['time'][:19]} UTC · ID {other['code']} · {label}"))
    facts=[]
    live=e.get("live",{})
    unusual=any(part in path for part in ("\\temp\\","\\downloads\\","\\appdata\\","\\users\\public\\")) or path.startswith("\\\\")
    if unusual:
        facts.append("Chemin temporaire, de profil ou de partage réseau à justifier.")
    if not path:
        facts.append("Chemin de l’image absent ou non interprétable.")
    if s["args"]:
        facts.append("Des arguments sont présents. Ils sont masqués pour limiter les données sensibles.")
    if executed:
        facts.append("Création d’un processus de même chemin dans les dix minutes autour de l’installation.")
    if detected:
        facts.append("Defender signale le même chemin dans cette fenêtre. Vérifier le résultat de la remédiation.")
    if live.get("changed"):
        facts.append("Le chemin enregistré aujourd’hui diffère du chemin historique. La vérification actuelle ne valide pas l’ancien fichier.")
    if live.get("trusted"):
        facts.append("Signature de confiance sur le fichier actuel, contrôlée hors ligne. Cela ne garantit pas son innocuité.")
    if detected and executed:
        severity,verdict="Critique","Activité potentiellement malveillante · détection et exécution corrélées"
    elif detected or live.get("bad_digest"):
        severity,verdict="Haute","Suspicion forte · compromission à confirmer"
    elif unusual and executed:
        severity,verdict="Haute","Exécution depuis un emplacement à risque · origine à vérifier"
    elif live.get("trusted") and live.get("consistent") and not unusual and not s["args"] and not any("partielle" in item[1] for item in links):
        severity,verdict="Faible","Probablement légitime · attaque non établie"
    else:
        severity,verdict="Moyenne","Indéterminé · installation à vérifier"
    if not detected:
        facts.append("Aucune détection Defender corrélée dans les événements lus. La couverture peut être incomplète.")
    advice=("Préserver les preuves, vérifier l’historique Defender et faire valider un éventuel isolement avant intervention."
            if severity in ("Critique","Haute") else
            "Comparer l’heure et le chemin avec une installation ou mise à jour autorisée. Vérifier l’éditeur et le compte initiateur.")
    return dict(level=severity,title="Service installé",host=e["host"],ip="",user=e["user"],
                time=e["time"],start=i+1,end=i+1,verdict=verdict,reasons=facts,advice=advice,
                related=[v for _,v in sorted(links)],service=s,live=live)


def describe(a,e):
    """Présentation commune de la fiche privée et du rapport HTML."""
    lines=[f"{a['level']}  ·  {a['verdict']}",f"{e['time'][:19]} UTC  ·  {e['host']}  ·  {e.get('channel') or e.get('source')}  ·  Réf. {e['ref']}"]
    if e.get("code"):
        lines[-1]+=f"  ·  ID {e['code']}"
    if a.get("service"):
        s=a["service"]
        lines.extend(["","SERVICE  ·  "+(s["name"] or "Nom absent"),
                      "Image historique   "+(s["path"] or "Non déterminée"),
                      "Démarrage   "+(s["mode"] or "Inconnu")+"    ·    Type   "+(s["type"] or "Inconnu"),
                      "Compte d’exécution   "+(s["account"] or "Inconnu"),
                      "Initiateur   "+(s["actor"] or "Non identifié")+"    ·    SID journalisé   "+(s["sid"] or "Absent")])
        live=a.get("live",{})
        if live:
            lines.extend(["","ÉTAT ACTUEL  ·  "+live["status"]])
            for key,label in (("key","Service"),("state","État"),("path","Image"),("sha256","SHA-256")):
                if live.get(key):
                    lines.append(label+"   "+live[key])
    else:
        lines.append(e["detail"])
    lines.extend(["","JUSTIFICATION",*("• "+r for r in a["reasons"])])
    if a.get("related"):
        lines.extend(["","ÉVÉNEMENTS ASSOCIÉS  ·  même hôte, ±10 minutes",*a["related"]])
    lines.extend(["","SUITE RECOMMANDÉE",a["advice"]])
    return "\n".join(lines)

