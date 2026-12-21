"""Lecture hors ligne des copies déposées, sans acquisition sur le poste."""
import json
import os
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from importlib.metadata import version
from tempfile import TemporaryDirectory
from threading import Timer

from engine import create, digest, save

FORMATS = {"ram": {".raw",".mem",".ram",".vmem",".lime",".dmp",".img",".dump"},
           "network": {".pcap",".pcapng",".cap"}}
PLUGINS = {
    "windows": ("windows.pslist.PsList","windows.netscan.NetScan","windows.dlllist.DllList"),
    "linux": ("linux.pslist.PsList","linux.sockstat.Sockstat","linux.library_list.LibraryList"),
}


class CaptureError(Exception):
    pass


def inspect_capture(path, mode, system):
    before=path.stat()
    if not before.st_size:
        raise CaptureError("Fichier vide. Vérifie la copie.")
    case=create(datetime.now(timezone.utc).year,0)
    case["images"].append(dict(name=path.name,bytes=before.st_size,sha256=digest(path)))
    case["analysis"]=dict(mode=mode,metrics={},tables=[],signals=[])
    if mode=="network":
        network(path,case["analysis"],case["warnings"])
    else:
        memory(path,system,case["analysis"],case["warnings"])
    after=path.stat()
    if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino):
        raise CaptureError("La copie a changé pendant l’examen. Relance sur une copie stable.")
    return save(case)


def table(report,name,headers,rows):
    report["tables"].append(dict(name=name,headers=headers,rows=rows))


def network(path,report,warnings):
    from scapy.all import PcapReader, IP, IPv6, TCP, UDP, DNS
    report["tool"]="Scapy "+version("scapy")
    flows={}
    queries=Counter()
    syn=defaultdict(dict)
    flagged=set()
    count=skipped=non_ip=0
    try:
        with PcapReader(str(path)) as packets:
            for packet in packets:
                if count>=500_000 or len(flows)>=20_000 or len(queries)>=20_000:
                    warnings.append("Analyse partielle. Limite de 500 000 paquets, 20 000 flux ou 20 000 requêtes DNS distinctes.")
                    break
                count+=1
                try:
                    ip=packet.getlayer(IP) or packet.getlayer(IPv6)
                    if ip is None:
                        non_ip+=1
                        continue
                    ts=float(packet.time)
                    utc=datetime.fromtimestamp(ts,timezone.utc).isoformat(timespec="microseconds")
                    segment=ip.payload
                    proto="TCP" if isinstance(segment,TCP) else "UDP" if isinstance(segment,UDP) else segment.name
                    ports=isinstance(segment,(TCP,UDP))
                    sport,dport=(segment.sport,segment.dport) if ports else ("","")
                    key=(ip.src,sport,ip.dst,dport,proto)
                    info=flows.setdefault(key,[0,0,utc,utc])
                    info[0]+=1
                    info[1]+=len(packet.original)
                    info[2]=min(info[2],utc)
                    info[3]=max(info[3],utc)
                    if proto=="TCP" and segment.flags.S and not segment.flags.A:
                        pair=(ip.src,ip.dst)
                        if pair not in flagged:
                            seen=syn[pair]
                            seen[dport]=ts
                            if len(seen)>=20:
                                latest=max(seen.values())
                                syn[pair]={p:t for p,t in seen.items() if latest-t<=60}
                                if len(syn[pair])>=20:
                                    flagged.add(pair)
                                    report["signals"].append(
                                        f"{ip.src} → {ip.dst} · SYN vers au moins 20 ports TCP distincts en 60 s, vers {utc}. "
                                        "Balayage possible. Vérifier les outils de supervision et les scans autorisés.")
                    dns=packet.getlayer(DNS)
                    if dns and not dns.qr and dns.qd:
                        question=dns.qd[0]
                        queries[ip.src,question.qname.decode("ascii","replace")[:255],question.qtype]+=1
                except (ValueError,TypeError,IndexError,AttributeError,OverflowError,OSError):
                    skipped+=1
    except Exception as exc:
        if not count:
            raise CaptureError("Capture réseau illisible. Vérifie le format PCAP ou PCAPNG.") from exc
        warnings.append("Lecture interrompue. Seule la partie décodée est présentée.")
    if not count:
        raise CaptureError("Aucun paquet lisible dans cette capture.")
    if skipped or non_ip or not flows:
        warnings.append(f"{non_ip} paquets hors IP ou non reconnus et {skipped} erreurs de décodage. Vérifie la couverture.")
    report["metrics"]={"Paquets lus":count,"Flux directionnels":len(flows),"Requêtes DNS":sum(queries.values())}
    table(report,"Flux par volume capturé",["Source","Port source","Destination","Port cible","Protocole","Paquets","Octets","Début UTC","Fin UTC"],
          [[*k,*v] for k,v in sorted(flows.items(),key=lambda x:-x[1][1])])
    table(report,"Questions DNS",["Client","Domaine","Type DNS","Nombre"],[[*k,v] for k,v in queries.most_common()])


def read_plugin(path,plugin,cache):
    command=["vol","-q","--offline","--cache-path",cache,"-s","/symbols","-r","jsonl","-f",str(path),plugin]
    rows=[]
    with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          env={**os.environ,"HOME":cache},cwd=cache) as proc:
        timer=Timer(600,proc.kill)
        timer.start()
        try:
            for line in proc.stdout:
                if not line.strip():
                    continue
                try:
                    pending=[json.loads(line)]
                    while pending:
                        if len(rows)>=20000:
                            proc.kill()
                            return rows,"Limite de 20 000 lignes atteinte."
                        row=pending.pop()
                        pending.extend(reversed(row.pop("__children",[]) or []))
                        rows.append({k:str(v)[:512] if v is not None else "" for k,v in row.items()})
                except (ValueError,AttributeError,TypeError,RecursionError):
                    proc.kill()
                    return rows,"Résultat incomplet. Vérifie les symboles et le format."
            code=proc.wait()
            if code:
                return rows,"Délai ou ressources dépassés." if code<0 else "Échec de lecture. Vérifie le système, le format et les symboles."
            return rows,""
        finally:
            timer.cancel()


def memory(path,system,report,warnings):
    report["tool"]="Volatility 3 · "+version("volatility3")+" · "+system.capitalize()
    with TemporaryDirectory() as cache:
        for label,plugin in zip(("Processus","Réseau en mémoire","Bibliothèques"),PLUGINS[system]):
            rows,issue=read_plugin(path,plugin,cache)
            if issue:
                warnings.append(plugin+" · "+issue)
            report["metrics"][label]=len(rows) if rows or not issue else "Indisponible"
            if rows:
                if label=="Bibliothèques":
                    seen=set()
                    for row in rows:
                        location=row.get("Path","").replace("\\","/").lower()
                        pid=row.get("PID","?")
                        if ("/temp/" in location or location.startswith(("/tmp/","/var/tmp/"))) and pid not in seen:
                            report["signals"].append(f"PID {pid} · bibliothèque chargée depuis un dossier temporaire ({row['Path']}). Vérifier son origine et le contexte d’installation. Une attaque reste à confirmer.")
                            seen.add(pid)
                keys=list(rows[0])
                table(report,label+" · "+plugin,keys,[[r.get(k,"") for k in keys] for r in rows])
    if not report["tables"]:
        raise CaptureError("Aucun résultat RAM exploitable. "+(" ".join(warnings) or "Vérifie la capture.")+
                           " Place les symboles du noyau correspondant dans symboles/"+system+"/ puis relance.")
