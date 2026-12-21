"""Normalisation des traces et corrélation explicable, sans exécuter les données."""
import hashlib
import ipaddress
import json
import re
import uuid
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone, timedelta
from pathlib import Path
if __package__:
    from . import services
else:
    import services

ROOT = Path("/cases")
LIMIT = 50000
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
SYS = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\S+)\s+(\S+)\s+(.+)")
SSH = re.compile(r"(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+)")
WIN = {"4624":"Succès", "4625":"Échec", "1102":"Journal effacé", "4720":"Création de compte",
       "7045":"Service installé", "4698":"Tâche créée", "4688":"Processus créé", "4726":"Compte supprimé"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def address(value):
    try:
        ip = ipaddress.ip_address(value)
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        return ""


def event(dt, host, kind, user, ip, detail, ref):
    if dt.tzinfo is None:
        raise ValueError("Fuseau manquant")
    return dict(time=dt.astimezone(timezone.utc).isoformat(timespec="microseconds"),
                host=host[:150], kind=kind, user=user[:120], ip=address(ip),
                detail=detail[:360], ref=str(ref)[:100])


def windows(node, ref):
    sys = node.find("{*}System")
    code = sys.findtext("{*}EventID", "")
    host = sys.findtext("{*}Computer", "")
    channel = sys.findtext("{*}Channel", "")
    provider = sys.find("{*}Provider")
    name = provider.get("Name", "") if provider is not None else ""
    fields = {e.get("Name"):e.text or "" for e in node.findall(".//{*}EventData/{*}Data")}
    dt = datetime.fromisoformat(sys.find("{*}TimeCreated").attrib["SystemTime"])
    kind = "Windows"
    if channel == "Security" and code=="4697":
        kind = "Service installé"
    elif channel == "Security" or name == "Microsoft-Windows-Security-Auditing":
        kind = WIN.get(code, kind)
    elif channel == "System" and code == "7045":
        kind = WIN[code]
    elif name == "Microsoft-Windows-Sysmon" or channel == "Microsoft-Windows-Sysmon/Operational":
        kind = {"1":"Processus créé","3":"Connexion réseau","11":"Fichier créé ou écrasé",
                "12":"Registre · création/suppression","13":"Registre · valeur définie",
                "14":"Registre · renommage"}.get(code,kind)
        if code in ("3","11","12","13","14"):
            return sysmon_event(dt,host,code,channel,kind,fields,sys.findtext("{*}EventRecordID") or ref)
    elif name == "Microsoft-Windows-Windows Defender":
        kind = {"1116":"Détection Defender","1117":"Action Defender"}.get(code,kind)
    info = " · ".join([channel, name, "ID "+code] + [fields[k] for k in
                     ("Threat Name","Action Name","Image","NewProcessName","ServiceName","TaskName","Status","LogonType") if fields.get(k)])
    item=event(dt, host, kind, fields.get("TargetUserName") or fields.get("User",""),
               fields.get("IpAddress",""), info, sys.findtext("{*}EventRecordID") or ref)
    security=sys.find("{*}Security")
    return services.decorate(item,code,channel,fields,security.get("UserID","") if security is not None else "")


def sysmon_event(dt,host,code,channel,kind,fields,ref):
    def get(key):
        return fields.get(key,"")[:1024]
    image=get("Image")
    meta=dict(image=image,pid=get("ProcessId"),guid=get("ProcessGuid").lower())
    if code=="3":
        direction={"true":"Sortante","false":"Entrante"}.get(get("Initiated").lower(),"Sens inconnu")
        meta.update(group="Réseau",direction=direction,protocol=get("Protocol"),
                    src=address(get("SourceIp")),dst=address(get("DestinationIp")),
                    sport=get("SourcePort"),dport=get("DestinationPort"),dns=get("DestinationHostname"))
        def endpoint(ip,port):
            return (f"[{ip}]" if ":" in ip else ip or "?")+":"+(port or "?")
        target=(f"{direction} {meta['protocol']} · {endpoint(meta['src'],meta['sport'])} → "
                f"{endpoint(meta['dst'],meta['dport'])} · {meta['dns']}")
    elif code=="11":
        meta.update(group="Fichiers",path=get("TargetFilename"))
        target=meta["path"]
    else:
        meta.update(group="Registre",path=get("TargetObject"),operation=get("EventType"),new=get("NewName"))
        target=(meta["operation"]+" · "+meta["path"]+(" → "+meta["new"] if meta["new"] else ""))
    item=event(dt,host,kind,get("User"),"","",ref)
    item.update(code=code,channel=channel[:120],sysmon=meta,
                detail=f"{kind} · {target}\nProcessus · {image or '?'} · PID {meta['pid'] or '?'} · {meta['guid']}")
    return item


def sysmon_signal(meta):
    image=meta["image"].lower()
    path=meta.get("path","").lower()
    if meta["group"]=="Réseau" and meta["direction"]=="Sortante" and meta["dst"]:
        dest=ipaddress.ip_address(meta["dst"])
        if dest.is_global and not dest.is_multicast and any(p in image for p in ("\\temp\\","\\downloads\\")):
            return "Moyenne","Connexion publique depuis Temp ou Downloads","Vérifier l’origine du programme et la destination distante."
    if meta["group"]=="Registre" and any(re.search(r"\\currentversion\\run(?:once)?(?:\\|$)",p,re.I)
                                           for p in (path,meta["new"])):
        return "Moyenne","Changement du démarrage automatique","Comparer la modification du registre aux installations autorisées."
    if meta["group"]=="Fichiers" and path.endswith((".exe",".dll",".bat",".cmd",".ps1",".vbs",".js",".lnk",".scr")):
        if "\\startup\\" in path:
            return "Haute","Fichier exécutable ou raccourci au démarrage","Vérifier le fichier, son origine et le processus créateur."
        if "\\temp\\" in path and "\\downloads\\" in image:
            return "Moyenne","Programme téléchargé écrivant un fichier actif dans Temp","Vérifier la signature et le contexte de cette installation."


def linux(line, index, year, tz):
    if line.startswith("{"):
        obj = json.loads(line)
        dt = datetime.fromtimestamp(int(obj["__REALTIME_TIMESTAMP"])/1000000, timezone.utc)
        host = str(obj.get("_HOSTNAME",""))
        message = str(obj.get("SYSLOG_IDENTIFIER",obj.get("_COMM",""))) + ": " + str(obj["MESSAGE"])
    else:
        stamp, host, message = SYS.match(line).groups()
        if stamp[:3] in MONTHS:
            month, day, clock = stamp.split()
            dt = datetime.fromisoformat(f"{year:04}-{MONTHS.index(month)+1:02}-{int(day):02}T{clock}")
        else:
            dt = datetime.fromisoformat(stamp)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
    match = SSH.search(message) if "sshd" in message else None
    user = ip = ""
    kind = "Linux"
    if match:
        status, user, ip = match.groups()
        kind = "Échec" if status == "Failed" else "Succès"
    elif "sudo" in message and "COMMAND=" in message:
        kind = "Commande sudo"
    elif "useradd" in message and "new user" in message:
        kind = "Création de compte"
    return event(dt,host,kind,user,ip,message,index)


def ingest(case, path, label, year, offset):
    # Ces dépendances sont réservées aux imports de fichiers dans Docker.
    from defusedxml import ElementTree as ET
    from evtx import PyEvtxParser
    meta = dict(name=label, sha256=digest(path), size=path.stat().st_size, read=0, skipped=0)
    case["sources"].append(meta)
    number = len(case["sources"])
    tz = timezone(timedelta(minutes=offset))
    with path.open("rb") as stream:
        head = stream.read(128)
    def consume(records, parse):
        for index, record in enumerate(records, 1):
            if len(case["events"]) >= LIMIT or index > 250000:
                case["warnings"].append(f"{label} — plafond de lecture atteint, analyse partielle.")
                break
            try:
                item = parse(record, index)
            except (ValueError, TypeError, AttributeError, KeyError, OverflowError, OSError, ET.ParseError):
                meta["skipped"] += 1
                continue
            item["source"] = number
            case["events"].append(item)
            meta["read"] += 1
    try:
        if head.startswith(b"ElfFile\x00"):
            meta["format"] = "Windows EVTX"
            reader = PyEvtxParser(str(path))
            consume(reader.records(), lambda r,i: windows(ET.fromstring(r["data"]), r["event_record_id"]))
        elif head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<") or head.startswith((b"\xff\xfe",b"\xfe\xff")):
            meta["format"] = "Windows XML"
            def nodes():
                for _, node in ET.iterparse(str(path),events=("end",)):
                    if node.tag.split("}")[-1] == "Event":
                        yield node
                        node.clear()
            consume(nodes(), windows)
        else:
            meta["format"] = "Syslog / journal JSON"
            with path.open(encoding="utf-8-sig", errors="replace") as f:
                consume(f, lambda line,i: linux(line.strip(),i,year,tz))
    except Exception as exc:
        case["warnings"].append(f"{label} — lecture interrompue ({type(exc).__name__}).")
    if meta["skipped"] or not meta["read"]:
        case["warnings"].append(f"{label} — {meta['skipped']} enregistrements ignorés, {meta['read']} lus.")


def correlate(events):
    """Un signal par type, hôte et origine. Fenêtre glissante de dix minutes."""
    recent = defaultdict(deque)
    users = defaultdict(Counter)
    by_account = defaultdict(deque)
    seen = set()
    alerts = []
    index=services.matches(events)
    for i, e in enumerate(events):
        if "service" in e:
            alerts.append(services.assess(events,i,index))
            continue
        host, ip, user = e["host"], e["ip"], e["user"]
        def flag(level, title, advice, start=i):
            key = (title, host, ip, user if not ip else "", i if title=="Détection Defender" else None)
            if key not in seen:
                seen.add(key)
                verdict="Suspicion à examiner · attaque non confirmée" if level=="Haute" else "Indéterminé · vérification nécessaire"
                alerts.append(dict(level="Moyenne" if level=="Revue" else level,title=title,host=host,ip=ip,user=user,
                                   verdict=verdict,reasons=[title+f" · événements {start+1} à {i+1}."],
                                   start=start+1,end=i+1,time=e["time"],advice=advice))
        if "sysmon" in e:
            signal=sysmon_signal(e["sysmon"])
            if signal:
                level,title,advice=signal
                key=(host,title,e["sysmon"]["guid"] or e["sysmon"]["image"],e["sysmon"].get("path") or e["sysmon"].get("dst"))
                if key not in seen:
                    seen.add(key)
                    alerts.append(dict(level=level,title=title,host=host,ip="",user=user,time=e["time"],
                                       start=i+1,end=i+1,verdict="Activité suspecte · attaque non confirmée",
                                       reasons=[title+" · Sysmon ID "+e["code"]],advice=advice))
            continue
        if e["kind"]=="Détection Defender":
            flag("Haute",e["kind"],"Vérifier la menace détectée et les actions suivantes dans l’historique de protection.")
        if e["kind"] in ("Journal effacé","Création de compte","Service installé","Tâche créée"):
            flag("Haute" if e["kind"]=="Journal effacé" else "Revue", e["kind"],
                 "Comparer avec les changements autorisés et identifier l’opérateur.")
        if not ip or not host or e["kind"] not in ("Échec","Succès"):
            continue
        t = datetime.fromisoformat(e["time"])
        queue = recent[host,ip]
        accounts = users[host,ip]
        same = by_account[host,ip,user]
        while queue and t-queue[0][0] > timedelta(minutes=10):
            _,_,old = queue.popleft()
            accounts[old] -= 1
            if not accounts[old]:
                del accounts[old]
            by_account[host,ip,old].popleft()
        if e["kind"] == "Échec":
            queue.append((t,i,user))
            accounts[user] += 1
            same.append(i)
            if len(queue) >= 5:
                flag("Revue","Au moins cinq échecs en dix minutes","Vérifier les tentatives et les erreurs de configuration.",queue[0][1])
            if len(accounts)-int("" in accounts)-int("-" in accounts) >= 3:
                flag("Revue","Trois comptes en échec en dix minutes","Vérifier si cette adresse est partagée.",queue[0][1])
        elif user and user != "-":
            if len(same)>=3:
                flag("Haute","Succès après au moins trois échecs en dix minutes",
                     "Confirmer la connexion avec le titulaire et examiner les événements suivants.",same[0])
    return sorted(alerts,key=lambda a:services.RANK[a["level"]])


def create(year,offset):
    return dict(id=uuid.uuid4().hex,created=now(),year=year,offset=offset,
                sources=[],events=[],warnings=[],images=[])


def save(case):
    events = case["events"]
    events.sort(key=lambda e:e["time"])
    case["alerts"] = correlate(events)
    case["counts"] = dict(Counter(e["kind"] for e in events))
    dest = ROOT / (case["id"]+".json")
    temp = dest.with_suffix(".tmp")
    temp.write_text(json.dumps(case,ensure_ascii=False),encoding="utf8")
    temp.replace(dest)
    summary = dict(id=case["id"],created=case["created"],events=len(events),
                   alerts=len(case["alerts"]),name=(case["images"] or case["sources"])[0]["name"])
    if "analysis" in case:
        a=case["analysis"]
        summary.update(mode=a["mode"],events=sum(len(t["rows"]) for t in a["tables"]),alerts=len(a["signals"]))
    temp.write_text(json.dumps(summary),encoding="utf8")
    temp.replace(dest.with_suffix(".summary"))
    return case["id"]

