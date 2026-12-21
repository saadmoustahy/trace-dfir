"""Mesures locales ponctuelles. Aucun export, écoute réseau ou élévation."""
import ipaddress
import socket
from datetime import datetime, timezone


def utc(timestamp):
    return datetime.fromtimestamp(timestamp,timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def size(value):
    if value is None:
        return "Inconnu"
    unit=1024**3 if value>=1024**3 else 1024**2
    return f"{value/unit:.1f} "+("Gio" if unit==1024**3 else "Mio")


def endpoint(addr):
    if not addr:
        return "—"
    host,port=addr[:2]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def external(remote):
    if not remote:
        return False
    try:
        ip=ipaddress.ip_address(remote[0])
        ip=getattr(ip,"ipv4_mapped",None) or ip
        return ip.is_global and not ip.is_multicast
    except ValueError:
        return False


def snapshot(api=None):
    state=dict(time=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
               processes={},network=[],ram=[],disks=[],warnings=[],signals=[])
    if api is None:
        try:
            import psutil as api
        except (ImportError,OSError):
            state["warnings"].append("Module psutil indisponible. Seuls les journaux sont examinés.")
            return state
    errors=(api.Error,OSError,ValueError,OverflowError,NotImplementedError)
    try:
        mem=api.virtual_memory()
        state["ram"]=[("RAM physique",mem.total),("Disponible",mem.available),
                      ("Utilisée estimée",mem.total-mem.available)]
        state["percent"]=mem.percent
    except errors:
        state["warnings"].append("Mémoire physique inaccessible.")
    try:
        for part in api.disk_partitions():
            if "cdrom" in part.opts or "remote" in part.opts or part.mountpoint.startswith("\\\\"):
                continue
            try:
                usage=api.disk_usage(part.mountpoint)
                state["disks"].append((part.mountpoint,part.fstype,size(usage.total),size(usage.free),f"{usage.percent} %"))
            except errors:
                state["warnings"].append("Un volume est inaccessible.")
    except errors:
        state["warnings"].append("Volumes inaccessibles.")
    processes=state["processes"]
    try:
        for proc in api.process_iter(["pid","ppid","name","exe","memory_info","create_time"],ad_value=None):
            p=proc.info
            processes[p["pid"]]=dict(pid=p["pid"],parent=p["ppid"],name=p["name"] or "Inconnu",
                                     image=p["exe"] or "",start=p["create_time"],
                                     rss=p["memory_info"].rss if p["memory_info"] else None,links=[])
    except errors:
        state["warnings"].append("Liste de processus incomplète.")
    try:
        sockets=api.net_connections(kind="inet")
    except errors:
        sockets=[]
        state["warnings"].append("Lecture réseau indisponible avec les droits actuels.")
    for c in sockets:
        p=processes.get(c.pid)
        protocol="TCP" if c.type==socket.SOCK_STREAM else "UDP"
        link=(protocol,endpoint(c.laddr),endpoint(c.raddr),c.status if protocol=="TCP" else "Datagramme",
              c.pid if c.pid is not None else "?",p["name"] if p else "Inconnu")
        state["network"].append(link)
        if not p:
            continue
        p["links"].append(link)
        path=p["image"].lower().replace("\\","/")
        if (protocol=="TCP" and c.status=="ESTABLISHED" and external(c.raddr)
                and ("/temp/" in path or "/downloads/" in path or path.startswith(("/tmp/","/var/tmp/")))
                and "signal" not in p):
            p["signal"]=f"Connexion TCP établie avec {link[2]} depuis un programme dans un dossier temporaire ou de téléchargement."
            state["signals"].append(p)
    state["network"].sort(key=lambda row:(row[3]!="ESTABLISHED",row[1]))
    return state


def process_detail(p,state):
    parent=state["processes"].get(p["parent"],{})
    lines=[f"{p['name']} · PID {p['pid']} · RAM résidente {size(p['rss'])}",
           "Chemin · "+(p["image"] or "Inaccessible"),
           f"Parent observé · {parent.get('name','Inconnu')} · PID {p['parent'] if p['parent'] is not None else '?'}",
           "Démarrage · "+(utc(p["start"]) if p["start"] else "Inconnu")]
    if "signal" in p:
        lines.extend(["Priorité moyenne · "+p["signal"],
                      "Vérifie la signature, l’origine du programme et la destination. Attaque non confirmée."])
    lines.append(f"{len(p['links'])} sockets observées · rapprochement par PID au moment de la mesure")
    lines.extend(" · ".join(link[:4]) for link in p["links"][:30])
    if len(p["links"])>30:
        lines.append("Liste complète dans Réseau.")
    return "\n".join(lines)


def add_views(state,table,write):
    """Retourne les vues indexées par leur cadre dans le Notebook."""
    views={}
    processes=state["processes"]
    ranked=sorted(processes.values(),key=lambda p:-(p["rss"] or 0))
    def view(title,headers,widths,rows,help_text,describe):
        tree=table(title,headers,widths)
        for i,row in enumerate(rows):
            tree.insert("","end",iid=str(i),values=row)
        def show(_=None):
            selection=tree.selection()
            text=describe(int(selection[0])) if selection else help_text
            write(text+"\n\nMesure locale · "+state["time"]+"\n"+" ".join(dict.fromkeys(state["warnings"])))
        views[str(tree.master)]=show
        tree.bind("<<TreeviewSelect>>",show)
    view("Processus",("PID","Parent","Nom","RAM résidente","Sockets","Chemin"),(65,70,165,120,80,420),
         [(p["pid"],p["parent"] if p["parent"] is not None else "?",p["name"],size(p["rss"]),len(p["links"]),p["image"] or "Inaccessible") for p in ranked],
         "Processus par utilisation mémoire · sélectionne une ligne pour voir les connexions associées.",
         lambda i:process_detail(ranked[i],state))
    def connection(i):
        proto,local,remote,status,pid,name=state["network"][i]
        text=f"{proto} · {status}\nLocal · {local}     Distant · {remote}\n"
        return text+(process_detail(processes[pid],state) if pid in processes else "Processus non identifié.")
    view("Réseau",("Protocole","Adresse locale","Adresse distante","État","PID","Processus"),(80,220,220,130,70,180),
         state["network"],"Sockets TCP et UDP visibles · LISTEN indique un port en écoute. Aucune capture de paquets.",connection)
    ram=[(label,size(value)) for label,value in state["ram"]]
    ram.extend((f"{i} · {p['name']} (PID {p['pid']})",size(p["rss"])) for i,p in enumerate(ranked[:10],1) if p["rss"] is not None)
    explanation=("RAM · utilisation et principaux processus résidents\nLes pages partagées peuvent être comptées plusieurs fois. "
                 "Une forte consommation seule ne prouve pas une attaque. Le contenu de la mémoire n’est pas copié.")
    view("RAM",("Mémoire physique et principaux processus","Taille"),(630,270),ram,explanation,
         lambda i:explanation if i<len(state["ram"]) else process_detail([p for p in ranked[:10] if p["rss"] is not None][i-len(state["ram"])],state))
    disks=state["disks"]
    view("Disques",("Volume","Format","Capacité","Libre","Occupation"),(300,130,150,150,130),disks,
         "Volumes locaux visibles · mesure de capacité uniquement. Aucun fichier personnel parcouru.",
         lambda i:"Volume · "+" · ".join(disks[i]))
    return views
