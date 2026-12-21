"""Investigation locale en mémoire. Fermer la fenêtre termine la session."""
import sys
sys.dont_write_bytecode = True
import argparse
import os
import subprocess
from collections import Counter
from xml.etree import ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

from traceapp.engine import correlate, linux, windows
from traceapp.services import describe
CHANNELS = {
    "System": "System",
    "Security": "Security",
    "Defender": "Microsoft-Windows-Windows Defender/Operational",
    "Sysmon": "Microsoft-Windows-Sysmon/Operational",
    "Application": "Application",
}
LIMIT = 5000


def sysmon_components():
    """Vérifier les composants connus sans ouvrir de journal d’événements."""
    import winreg
    for name in ("Sysmon","Sysmon64","Sysmon64a","SysmonDrv"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                "SYSTEM\\CurrentControlSet\\Services\\"+name):
                return True
        except FileNotFoundError:
            continue
    return False


def sysmon_status():
    """gl lit la configuration du canal. Seul qe lit les événements."""
    try:
        exe=Path(os.environ["SystemRoot"])/"System32"/"wevtutil.exe"
        result=subprocess.run([str(exe),"gl",CHANNELS["Sysmon"],"/f:xml","/uni:true"],
                              capture_output=True,timeout=10,
                              creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        if result.returncode==15007:
            return "partial" if sysmon_components() else "absent"
        if result.returncode==5:
            return "denied"
        if result.returncode==0:
            enabled=ET.fromstring(result.stdout).get("enabled")
            return {"true":"available","false":"disabled"}.get(enabled,"unknown")
    except (OSError,subprocess.TimeoutExpired,ET.ParseError,KeyError,ImportError):
        pass
    return "unknown"


def ask_sysmon(hours):
    import ctypes
    message=(f"Sysmon est disponible sur ce PC. Autorises-tu Trace à lire ses événements "
             f"des {hours} dernières heures pour cet examen uniquement ?\n\n"
             "Jusqu’à 5 000 événements peuvent contenir des noms de comptes, des chemins et des commandes. "
             "Trace les analysera en mémoire avec les autres journaux. Si Windows refuse la lecture standard, "
             "une autorisation Windows PowerShell sera demandée pour cette seule lecture.\n\n"
             "Oui — inclure Sysmon dans cet examen.\nNon — continuer sans lire Sysmon.")
    # Fenêtre Windows au premier plan, choix Non par défaut. Seul IDYES vaut accord.
    return ctypes.windll.user32.MessageBoxW(
        None,message,"Trace | Autoriser la lecture de Sysmon ?",0x40000|0x10000|0x100|0x20|0x04)==6


SYSMON_MESSAGES={
    "absent":"Sysmon n’est pas installé sur ce PC. Tu peux l’installer avec le bouton ci-dessous.",
    "partial":"Composant détecté, mais canal absent. Vérifie l’installation existante.",
    "disabled":"Le canal Sysmon est désactivé. Aucune lecture effectuée.",
    "denied":"Accès à la configuration refusé. Présence non vérifiée.",
    "unknown":"Impossible de vérifier la disponibilité. Aucune lecture effectuée.",
    "declined":"Lecture non autorisée pour cet examen. Les autres sources ont été conservées.",
}


def journal(start, end):
    args = ["/usr/bin/journalctl", "--no-pager", "--output=json", "--reverse",
            f"--lines={LIMIT}", "--output-fields=MESSAGE,_HOSTNAME,SYSLOG_IDENTIFIER,_COMM",
            "--since=@" + str(int(start.timestamp())), "--until=@" + str(int(end.timestamp()))]
    result = subprocess.run(args,capture_output=True,timeout=90)
    if result.returncode:
        return None, "Journal inaccessible."
    lines = result.stdout.decode("utf8",errors="replace").splitlines()
    if not lines:
        return None, "Aucun événement accessible."
    return lines, "Plafond de 5 000 événements atteint." if len(lines)>=LIMIT else ""


def query(channel, start, end, *, sample=None, allow_elevation=False):
    exe = Path(os.environ["SystemRoot"]) / "System32" / "wevtutil.exe"
    args = [str(exe), "qe", CHANNELS[channel]]
    if sample is not None:
        args[2] = str(sample)
        args.append("/lf:true")
    args += ["/rd:true", "/f:xml", "/uni:true", "/e:Events",
             f"/q:*[System[TimeCreated[@SystemTime>='{start}' and @SystemTime<='{end}']]]"]
    if channel=="Security":
        from actions_windows import stream_security
        result=stream_security(args)
        if not result.returncode:
            return result.stdout, "" if any(result.stdout) else "Aucun événement renvoyé sur la période."
    else:
        args.append(f"/c:{LIMIT}")
        result = subprocess.run(args, capture_output=True, timeout=90,
                            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if result.returncode:
        if result.returncode==5:
            if channel=="Sysmon" and allow_elevation and sample is None:
                from actions_windows import READ_SYSMON,execute
                try:
                    xml=execute(READ_SYSMON,start,end)
                except (RuntimeError,OSError) as exc:
                    return None, str(exc) if isinstance(exc,RuntimeError) else "Autorisation Windows indisponible."
                return checked_xml(xml)
            return None, "Accès refusé (5). Trace n’a pas les droits de lecture pour ce journal."
        if result.returncode==15007:
            return None, "Canal introuvable (15007). Vérifier si la source est installée et activée."
        return None, f"Lecture impossible (code Windows {result.returncode}). Vérifier les droits et la présence du canal."
    xml = result.stdout.decode("utf-16-le").lstrip("\ufeff").strip()
    return checked_xml(xml)


def checked_xml(xml):
    count = xml.count("</Event>")
    if not count:
        return None, "Aucun événement renvoyé sur la période."
    warning = "Plafond atteint. Seuls les 5 000 événements les plus récents sont inclus." if count >= LIMIT else ""
    return xml, warning


def collect(channels, hours):
    channels=list(dict.fromkeys(channels))
    state="excluded"
    if "Sysmon" in channels:
        state=sysmon_status()
        if state=="available":
            state="authorized" if ask_sysmon(hours) is True else "declined"
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    data = dict(start=stamp(start), end=stamp(end), warnings=[], events=[], sources={},sysmon_state=state)
    for name in channels:
        if name=="Sysmon" and state!="authorized":
            data["sources"][name]=0
            data["warnings"].append("Sysmon — "+SYSMON_MESSAGES[state])
            continue
        skipped = 0
        before = len(data["events"])
        try:
            if name == "journalctl":
                records, issue = journal(start,end)
            else:
                xml, issue = query(name, data["start"], data["end"],
                                   allow_elevation=name=="Sysmon" and state=="authorized")
                if name=="Security" and isinstance(xml,tuple):
                    items,skipped=xml
                    data["events"].extend(items)
                    records=[]
                else:
                    records = ET.fromstring(xml) if xml else []
            for index,raw in enumerate(records or [],1):
                try:
                    if name == "journalctl":
                        item = linux(raw,index,end.year,timezone.utc)
                    else:
                        item = windows(raw,index)
                    item["source"] = name
                    data["events"].append(item)
                except (ValueError,TypeError,AttributeError,KeyError,OverflowError,OSError):
                    skipped += 1
        except (RuntimeError, OSError, subprocess.TimeoutExpired, UnicodeError, ET.ParseError) as error:
            issue = f"Lecture interrompue ({type(error).__name__})."
        data["sources"][name]=len(data["events"])-before
        if skipped:
            data["warnings"].append(f"{name} — {skipped} événements illisibles.")
        if issue:
            data["warnings"].append(f"{name} — {issue}")
    data["events"].sort(key=lambda e:e["time"])
    if os.name=="nt":
        from service_local import enrich
        enrich(data["events"])
    data["alerts"]=correlate(data["events"])
    data["counts"]=Counter(e["kind"] for e in data["events"])
    return data


def include_security(data,xml):
    include_channel(data,xml,"Security")


def include_sysmon(data,xml,end):
    include_channel(data,xml,"Sysmon")
    data.update(sysmon_state="authorized",sysmon_end=end)


def include_channel(data,xml,source):
    """Recalculer le rapport de la session sans écrire les journaux sur disque."""
    if source=="Security" and isinstance(xml,tuple):
        items,skipped=xml
    else:
        records=ET.fromstring(xml)
        if records.tag!="Events":
            raise ValueError("Export inattendu")
        items=[]
        skipped=0
        for i,node in enumerate(records,1):
            try:
                item=windows(node,i)
                if item["channel"]!=CHANNELS[source]:
                    raise ValueError("Canal inattendu")
                item["source"]=source
                items.append(item)
            except (ValueError,TypeError,AttributeError,KeyError,OverflowError):
                skipped+=1
    if not items and skipped:
        raise ValueError("Événements illisibles")
    events=[e for e in data["events"] if e["source"]!=source]+items
    events.sort(key=lambda e:e["time"])
    warnings=[w for w in data["warnings"] if not w.startswith(source+" —")]
    if not items:
        warnings.append(f"{source} — Accès autorisé, aucun événement sur cette période.")
    if skipped:
        warnings.append(f"{source} — {skipped} événements illisibles.")
    if source!="Security" and len(records)>=LIMIT:
        warnings.append(f"{source} — Plafond de 5 000 événements atteint.")
    data.update(events=events,alerts=correlate(events),warnings=warnings,
                counts=Counter(e["kind"] for e in events),sources={**data["sources"],source:len(items)})


def display(data, tk, ttk):
    """Aucun serveur, fichier de rapport ou historique de recherche."""
    from etat_local import snapshot,add_views,process_detail
    live=snapshot()
    root = tk.Tk()
    root.title("Trace | Examiner mon PC")
    root.geometry("1150x800")
    root.minsize(730,560)
    root.configure(bg="#f1f5f9")
    header = tk.Frame(root,bg="#102338",padx=22,pady=16)
    header.pack(fill="x")
    tk.Button(header,text="Fermer la session",command=root.destroy,
              bg="#a4f2dd",fg="#102338",relief="flat",padx=12,pady=7).pack(side="right")
    tk.Label(header,text="TRACE    /    Investigation locale",font=("Segoe UI",16,"bold"),
             fg="white",bg="#102338").pack(anchor="w")
    tk.Label(header,text="En mémoire uniquement   ·   Aucun enregistrement dans Trace",
             fg="#74e3c3",bg="#102338").pack(anchor="w")
    body = tk.Frame(root,bg="#f1f5f9",padx=18,pady=12)
    body.pack(fill="both",expand=True)
    events,alerts = data["events"],data["alerts"]
    summary=tk.Frame(body,bg="#f1f5f9")
    summary.pack(fill="x")
    def label(text,color="#16334b",size=10):
        tk.Label(summary,text=text,bg="#f1f5f9",fg=color,anchor="w",justify="left",
                 font=("Segoe UI",size),wraplength=960).pack(fill="x",pady=2)
    def render_summary():
        for child in summary.winfo_children():
            child.destroy()
        total=len(alerts)+len(live["signals"])
        label(f"{len(events):,} événements   ·   {total} alerte{'s' if total!=1 else ''}   ·   "
              f"{data['start'][:16].replace('T',' ')} au {data['end'][:16].replace('T',' ')} UTC",size=13)
        label("    |    ".join(f"{k}  {v}" for k,v in data["sources"].items()))
        label(f"État du PC à {live['time']}   ·   {len(live['processes'])} processus   ·   "
              f"{len(live['network'])} sockets   ·   RAM {live.get('percent','?')} % utilisée"
              +("   ·   Mesure partielle, voir Bilan" if live["warnings"] else ""),"#046956")
        if data.get("sysmon_end"):
            label("Sysmon seul actualisé jusqu’au "+data["sysmon_end"][:19].replace("T"," ")+" UTC.")
        for warning in data["warnings"]:
            label(warning,"#923c17")
        if live["signals"]:
            label(f"{len(live['signals'])} processus à vérifier · priorité moyenne · attaque non confirmée.","#835800")
        if not events:
            label("Aucun événement exploitable. Vérifie les droits et les journaux disponibles.","#923c17")
        elif not alerts:
            label("Aucun signal dans les journaux accessibles selon les règles actives.")
        else:
            label("Gravité maximale des journaux · "+alerts[0]["level"]+"     |     "+alerts[0]["verdict"],"#154c56")
    render_summary()
    actions=ttk.Frame(body)
    if os.name=="nt":
        actions.pack(fill="x",pady=4)
    panes=ttk.Panedwindow(body,orient="vertical")
    panes.pack(fill="both",expand=True,pady=8)
    tabs=ttk.Notebook(panes,height=145)
    panes.add(tabs,weight=1)

    def table(title,columns,widths):
        frame=ttk.Frame(tabs)
        tabs.add(frame,text=title)
        tree=ttk.Treeview(frame,columns=columns,show="headings",selectmode="browse")
        for key,width in zip(columns,widths):
            tree.heading(key,text=key)
            tree.column(key,width=width,minwidth=45)
        scroll=ttk.Scrollbar(frame,orient="vertical",command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y")
        tree.pack(fill="both",expand=True)
        return tree

    findings=table("Alertes",("Gravité","Heure UTC","Signal","Sujet","Verdict"),(85,155,185,185,300))
    timeline=table("Chronologie",("N°","Heure UTC","Source","Type","Compte","IP","Réf."),(50,165,100,170,130,130,85))
    stats=table("Bilan",("Type d’événement","Nombre"),(500,150))
    sysmon=table("Sysmon",("Heure UTC","ID","Événement","Compte","Image / détail"),(170,55,160,140,420)) if "Sysmon" in data["sources"] else None
    panel=ttk.Frame(panes)
    panes.add(panel,weight=3)
    toolbar=ttk.Frame(panel)
    toolbar.pack(fill="x")
    ttk.Label(toolbar,text="Fiche d’investigation",font=("Segoe UI",11,"bold")).pack(side="left")
    detail=tk.Text(panel,wrap="word",height=13,padx=12,pady=8,font=("Segoe UI",10),
                   relief="flat",fg="#102338",exportselection=False)
    scroll=ttk.Scrollbar(panel,command=detail.yview)
    scroll.pack(side="right",fill="y")
    detail.configure(yscrollcommand=scroll.set)
    detail.pack(fill="both",expand=True)
    colors={"Critique":"#a20e37","Haute":"#a53511","Moyenne":"#835800","Faible":"#046956"}
    for level,color in colors.items():
        findings.tag_configure(level,foreground=color)
    def write(text,level=""):
        detail.configure(state="normal")
        detail.delete("1.0","end")
        detail.insert("end",text)
        detail.tag_configure("headline",foreground=colors.get(level,"#08675f"),font=("Segoe UI",11,"bold"))
        detail.tag_add("headline","1.0","1.end")
        detail.yview_moveto(0)
        detail.configure(state="disabled")
    live_views=add_views(live,table,write)
    page_size=500
    page=0
    nav=ttk.Frame(timeline.master)
    nav.pack(side="bottom",fill="x",before=timeline)
    def show_page(number):
        nonlocal page
        page=max(0,min(number,(len(events)-1)//page_size))
        start=page*page_size
        timeline.delete(*timeline.get_children())
        for i,e in enumerate(events[start:start+page_size],start+1):
            timeline.insert("","end",iid=str(i),values=(i,e["time"][:19],e["source"],e["kind"],e["user"],e["ip"],e["ref"]))
        position.configure(text=f"{start+1 if events else 0} – {min(start+page_size,len(events))} sur {len(events)}")
        timeline.yview_moveto(0)
    for title,move in [("Début",lambda:0),("Précédent",lambda:page-1),("Suivant",lambda:page+1),("Fin",lambda:len(events)//page_size)]:
        ttk.Button(nav,text=title,command=lambda fn=move:show_page(fn())).pack(side="left")
    position=ttk.Label(nav)
    position.pack(side="left",padx=8)
    def refresh():
        nonlocal events,alerts
        events,alerts=data["events"],data["alerts"]
        render_summary()
        for tree in (findings,timeline,stats,sysmon):
            if tree is None:
                continue
            tree.delete(*tree.get_children())
        for i,a in enumerate(alerts):
            subject=a.get("service",{}).get("name") or a["user"] or a["ip"] or "—"
            findings.insert("","end",iid=str(i),tags=(a["level"],),values=(a["level"],a["time"][:19],a["title"],subject,a["verdict"]))
        position_live=sum(a["level"] in ("Critique","Haute") for a in alerts)
        for i,p in enumerate(live["signals"]):
            findings.insert("",position_live+i,iid=f"live-{i}",tags=("Moyenne",),
                            values=("Moyenne",live["time"][:19],"Processus et réseau",p["name"],"Attaque non confirmée"))
        show_page(0)
        if sysmon is not None:
            for i in range(len(events),0,-1):
                e=events[i-1]
                if e["source"]=="Sysmon":
                    sysmon.insert("","end",iid=str(i),values=(e["time"][:19],e.get("code",""),e["kind"],e["user"],e.get("image") or e["detail"].split("\n")[0]))
        for kind,count in data["counts"].most_common():
            stats.insert("","end",values=(kind,count))
        if findings.get_children():
            findings.selection_set(findings.get_children()[0])
        if sysmon is not None and data.get("sysmon_end"):
            tabs.select(3)
        elif alerts or live["signals"]:
            tabs.select(0)
        else:
            tabs.select(2)
        tab_changed(None)

    def show_alert(_):
        if tabs.index("current")!=0:
            return
        if findings.selection():
            row=findings.selection()[0]
            if row.startswith("live-"):
                p=live["signals"][int(row[5:])]
                write(process_detail(p,live)+"\nMesure · "+live["time"],"Moyenne")
                return
            a=alerts[int(row)]
            write(describe(a,events[a["end"]-1]),a["level"])
        else:
            write("Aucune alerte sélectionnée. Consulte le bilan pour vérifier la couverture.")
    def jump(_):
        if findings.selection():
            if findings.selection()[0].startswith("live-"):
                tabs.select(next(iter(live_views)))
                tree=tabs.nametowidget(tabs.select()).winfo_children()[0]
                pid=live["signals"][int(findings.selection()[0][5:])]["pid"]
                key=next(k for k in tree.get_children() if str(tree.set(k,"PID"))==str(pid))
                tree.selection_set(key)
                tree.see(key)
                return
            row=str(alerts[int(findings.selection()[0])]["end"])
            tabs.select(1)
            show_page((int(row)-1)//page_size)
            timeline.selection_set(row)
            timeline.see(row)
    def show_event(_):
        if timeline.selection():
            e=events[int(timeline.selection()[0])-1]
            write(f"{e['source']} · {e['kind']} · {e['time']}\n{e['detail']}\n{e.get('service',{}).get('path','')}")
    def show_sysmon(_):
        if sysmon.selection():
            e=events[int(sysmon.selection()[0])-1]
            write(f"Sysmon · {e['time']} · Réf. {e['ref']}\n{e['detail']}\nCompte · {e['user'] or 'Non indiqué'}")
        else:
            total=data["sources"]["Sysmon"]
            info="\n".join(w for w in data["warnings"] if w.startswith("Sysmon —"))
            write(f"Sysmon · {total} événements\n{info}\nSélectionne une ligne pour consulter son détail." if total else "Sysmon · Aucun événement chargé\n"+info)
    def tab_changed(_):
        if tabs.select() in live_views:
            live_views[tabs.select()]()
        elif tabs.index("current")==0:
            show_alert(None)
        elif tabs.index("current")==1:
            if timeline.selection():
                show_event(None)
            else:
                write("Sélectionne un événement pour consulter sa source.")
        elif tabs.index("current")==3:
            show_sysmon(None)
        else:
            write("Bilan de l’examen · journaux\n"+"\n".join(f"{k} · {v}" for k,v in Counter(a["level"] for a in alerts).items())
                  +"\n"+" \n".join(data["warnings"])+f"\nÉtat du PC · {live['time']} · {len(live['signals'])} alertes de priorité moyenne.\n"
                  +"\n".join(dict.fromkeys(live["warnings"]))+"\nLa période sélectionnée concerne uniquement les journaux. "
                  "Les droits du compte peuvent limiter les mesures. Aucune action de réponse exécutée.")
    ttk.Button(toolbar,text="Voir la source de l’alerte",command=lambda:jump(None)).pack(side="right")
    tabs.bind("<<NotebookTabChanged>>",tab_changed)
    findings.bind("<<TreeviewSelect>>",show_alert)
    findings.bind("<Double-1>",jump)
    timeline.bind("<<TreeviewSelect>>",show_event)
    if sysmon is not None:
        sysmon.bind("<<TreeviewSelect>>",show_sysmon)
    refresh()
    if os.name=="nt":
        from actions_windows import buttons
        buttons(root,actions,data,refresh,include_security,include_sysmon)
    def bring_forward():
        root.deiconify()
        root.lift()
        root.attributes("-topmost",True)
        root.after(400,lambda:root.attributes("-topmost",False))

    def opened():
        bring_forward()
        if os.environ.get("TRACE_WINDOW")=="1" and sys.stdin and sys.stdout:
            import threading
            requested=threading.Event()
            def listen():
                while True:
                    message=os.read(0,128)
                    if not message:
                        return
                    if b"show" in message:
                        requested.set()
            def check_request():
                if requested.is_set():
                    requested.clear()
                    bring_forward()
                root.after(200,check_request)
            threading.Thread(target=listen,daemon=True).start()
            check_request()
            os.write(1,b"ready\n")
    root.after(100,opened)
    root.bind("<Escape>",lambda _:root.destroy())
    root.mainloop()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--heures",type=int,default=24,choices=range(1,169),metavar="1-168")
    parser.add_argument("--journaux",nargs="+",choices=CHANNELS.keys())
    parser.add_argument("--apercu",action="store_true")
    args=parser.parse_args()
    if os.name=="nt":
        channels=list(dict.fromkeys(args.journaux or ["System","Security","Defender","Sysmon"]))
    elif sys.platform.startswith("linux") and not args.journaux:
        channels=["journalctl"]
    else:
        parser.error("Windows ou Linux avec systemd requis. --journaux est réservé à Windows.")
    print(f"Trace | {args.heures} h | {', '.join(channels)} | 5 000 événements maximum par journal hors Security.")
    if args.apercu:
        return
    import tkinter as tk
    from tkinter import ttk
    print("Analyse locale en cours. Le rapport disparaîtra à la fermeture de la fenêtre.",flush=True)
    try:
        display(collect(channels,args.heures),tk,ttk)
    except tk.TclError:
        sys.exit("Fenêtre indisponible. Vérifier la session graphique et Tk.")


if __name__=="__main__":
    try:
        main()
    except ImportError:
        sys.exit("Vérifier l’installation de Python avec Tk et la présence du dossier traceapp.")
    except KeyboardInterrupt:
        sys.exit("Examen interrompu.")
