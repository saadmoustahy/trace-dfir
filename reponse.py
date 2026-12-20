"""Exécuteur local uniquement. Le rapport n'est jamais traité comme du code."""
import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def proposal(case, number, hostname):
    if not re.fullmatch("[a-f0-9]{32}",case["id"]) or not 1 <= number <= len(case["alerts"]):
        raise ValueError("Dossier ou numéro de signal invalide.")
    alert = case["alerts"][number-1]
    host = alert["host"].lower()
    if not re.fullmatch("[a-z0-9][a-z0-9.-]{0,252}",host) or host != hostname.lower():
        raise ValueError("Le nom d’hôte local doit correspondre exactement au journal.")
    ip = ipaddress.IPv4Address(alert["ip"])
    if not ip.is_global or ip.is_multicast:
        raise ValueError("Seule une IPv4 publique unicast est admise.")
    identity = f"{case['id']}:{host}:{ip}:{number}"
    return str(ip), "trace_"+hashlib.sha256(identity.encode()).hexdigest()[:20]


def command(ip, name, undo, system):
    # ip et name sont construits par proposal. Les champs libres restent hors commande.
    if system == "Windows":
        exe = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
        if undo:
            script = f"Remove-NetFirewallRule -Name '{name}' -ErrorAction Stop"
        else:
            script = (f"New-NetFirewallRule -Name '{name}' -DisplayName '{name}' "
                      f"-Direction Inbound -Action Block -RemoteAddress '{ip}' -ErrorAction Stop")
        return [str(exe),"-NoProfile","-NonInteractive","-Command",script],None
    if system == "Linux":
        if undo:
            return ["/usr/sbin/nft","delete","table","inet",name],None
        rules = (f"create table inet {name}\n"
                 f"add chain inet {name} incoming {{ type filter hook input priority -10; policy accept; }}\n"
                 f"add rule inet {name} incoming ip saddr {ip} drop\n")
        return ["/usr/sbin/nft","-f","-"],rules
    raise ValueError("Système non pris en charge.")


def execute(case, number, apply=False, undo=False):
    host=socket.gethostname()
    ip,name=proposal(case,number,host)
    args,data=command(ip,name,undo,platform.system())
    action="RETIRER" if undo else "BLOQUER"
    print(f"Dossier {case['id']} · signal {number} · machine locale {host} · règle {name}")
    print(f"{action} · trafic entrant depuis {ip}, tous ports. Risque de coupure d’accès partagé ou distant.")
    print("Contrôler les journaux, l’autorisation, la provenance du rapport et l’accès de secours.")
    if not apply:
        return "simulation"
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return "refus"
    phrase=f"OK {action} {ip} {host} {name}"
    if input(f"Pour autoriser cette action unique, saisir exactement « {phrase} »\n> ") != phrase:
        return "refus"
    subprocess.run(args,input=data,text=True,check=True,timeout=30,shell=False)
    return "commande acceptée, vérifier la politique effective sur l’hôte"


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rapport",type=Path)
    p.add_argument("numero",type=int)
    p.add_argument("--appliquer",action="store_true",help="Demander une confirmation interactive")
    p.add_argument("--retirer",action="store_true",help="Retirer la règle dédiée")
    args=p.parse_args()
    try:
        case=json.loads(args.rapport.read_bytes())
        result=execute(case,args.numero,args.appliquer,args.retirer)
        print(datetime.now(timezone.utc).isoformat(),result)
        if result=="refus":
            sys.exit(2)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,EOFError,subprocess.SubprocessError) as exc:
        sys.exit(f"Opération interrompue ({type(exc).__name__}). Vérifier l’état du pare-feu.")

