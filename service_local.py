"""Lecture locale limitée aux services enregistrés et aux exécutables locaux associés."""
import ctypes as ct
import hashlib
import os
import re
import uuid
from pathlib import Path
from traceapp.services import binary, norm


def current_state(name):
    """Demander uniquement le statut du service enregistré."""
    api=ct.WinDLL("advapi32.dll")
    ptr=ct.c_void_p
    api.OpenSCManagerW.restype=api.OpenServiceW.restype=ptr
    api.OpenSCManagerW.argtypes=[ct.c_wchar_p,ct.c_wchar_p,ct.c_uint32]
    api.OpenServiceW.argtypes=[ptr,ct.c_wchar_p,ct.c_uint32]
    api.QueryServiceStatus.argtypes=[ptr,ct.POINTER(ct.c_uint32)]
    api.CloseServiceHandle.argtypes=[ptr]
    manager=api.OpenSCManagerW(None,None,1)
    if not manager:
        return "État inaccessible"
    try:
        handle=api.OpenServiceW(manager,name,4)
        if not handle:
            return "État inaccessible"
        try:
            status=(ct.c_uint32*7)()
            if api.QueryServiceStatus(handle,status):
                return {1:"Arrêté",4:"En cours d’exécution",7:"Suspendu"}.get(status[1],"En transition")
            return "État inaccessible"
        finally:
            api.CloseServiceHandle(handle)
    finally:
        api.CloseServiceHandle(manager)


def signature(path):
    """WinVerifyTrust sans interface, sans accès réseau ni interrogation de révocation."""
    ptr=ct.c_void_p
    word=ct.c_uint32
    class File(ct.Structure):
        _fields_=[("size",word),("name",ct.c_wchar_p),("handle",ptr),("subject",ptr)]
    class Trust(ct.Structure):
        _fields_=[("size",word),("policy",ptr),("client",ptr),("ui",word),
                  ("revocation",word),("choice",word),("file",ct.POINTER(File)),
                  ("state",word),("handle",ptr),("url",ptr),("flags",word),
                  ("context",word),("settings",ptr)]
    info=File(ct.sizeof(File),str(path),None,None)
    trust=Trust(size=ct.sizeof(Trust),ui=2,choice=1,file=ct.pointer(info),flags=0x1000|0x10)
    guid=ct.create_string_buffer(uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    verify=ct.WinDLL("wintrust.dll").WinVerifyTrust
    verify.argtypes=[ptr,ptr,ct.POINTER(Trust)]
    verify.restype=word
    return verify(None,guid,ct.byref(trust))


def inventory():
    import winreg
    result={}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\CurrentControlSet\Services") as root:
        for n in range(winreg.QueryInfoKey(root)[0]):
            try:
                key=winreg.EnumKey(root,n)
                with winreg.OpenKey(root,key) as entry:
                    image=binary(winreg.QueryValueEx(entry,"ImagePath")[0])
                    if not image:
                        continue
                    result[key.casefold()]=(key,image)
                    display=winreg.QueryValueEx(entry,"DisplayName")[0]
                    if isinstance(display,str):
                        result.setdefault(display.casefold(),(key,image))
            except (OSError,AttributeError,TypeError):
                continue
    return result


def expand(path):
    path=path.removeprefix("\\??\\")
    for prefix,variable in [("\\systemroot\\","SystemRoot"),("%systemroot%\\","SystemRoot"),
                            ("%windir%\\","SystemRoot"),("%programfiles%\\","ProgramFiles")]:
        if path.lower().startswith(prefix):
            return os.path.join(os.environ[variable],path[len(prefix):])
    return path


def family(path):
    # Seule la version du paquet WindowsApps peut varier.
    return re.sub(r"(\\windowsapps\\[^\\]+)_\d+(?:\.\d+){3}_",r"\1_VERSION_",norm(path))


def check(service,registry):
    entry=registry.get(service["name"].casefold())
    if not entry:
        return dict(status="Service non retrouvé par son nom. Suppression ou nom différent possibles.")
    key,raw=entry
    path=expand(raw)
    previous=expand(service["path"])
    info=dict(key=key,state=current_state(key),path=path,changed=norm(path)!=norm(previous),
              consistent=bool(previous) and family(previous)==family(path))
    # Aucun chemin libre du journal n'est ouvert. Éviter réseaux, liens et points de jonction.
    if not re.fullmatch(r"[a-zA-Z]:\\[^:]*\.(?:exe|sys)",path,re.I):
        return dict(info,status="Vérification limitée aux images locales EXE et SYS.")
    target=Path(path)
    if ct.windll.kernel32.GetDriveTypeW(target.anchor)!=3:
        return dict(info,status="Support non local ou non fixe.")
    try:
        for parent in [*reversed(target.parents),target]:
            stat=parent.lstat()
            if not stat.st_file_attributes & 0x400:
                continue
            if stat.st_reparse_tag==0xa0000003 and parent.parent.name.lower()=="windowsapps":
                dest=os.readlink(parent).removeprefix("\\\\?\\")
                if (re.fullmatch(r"[a-zA-Z]:\\WindowsApps\\"+re.escape(parent.name),dest,re.I)
                    and ct.windll.kernel32.GetDriveTypeW(dest[:3])==3):
                    target=Path(dest)/target.relative_to(parent)
                    if all(not p.lstat().st_file_attributes & 0x400 for p in [*reversed(target.parents),target]):
                        break
            return dict(info,status="Lien ou point de redirection ignoré.")
        if not target.is_file() or target.stat().st_size>200_000_000:
            return dict(info,status="Fichier absent ou supérieur à 200 Mo.")
        with target.open("rb") as f:
            info["sha256"]=hashlib.file_digest(f,"sha256").hexdigest()
        code=signature(target)
        info.update(trusted=code==0,bad_digest=code==0x80096010)
        status={0:"Signature Authenticode valide hors ligne",
                0x80096010:"Empreinte invalide pour la signature",
                0x800B0100:"Signature intégrée absente ou introuvable"}.get(code,f"Signature non vérifiée (0x{code:08X})")
        return dict(info,status=status)
    except OSError:
        return dict(info,status="Fichier absent ou inaccessible.")


def enrich(events):
    services=[e for e in events if e.get("service",{}).get("name")]
    if not services:
        return
    try:
        registry=inventory()
    except OSError:
        registry={}
    cache={}
    for e in services:
        s=e["service"]
        key=s["name"],s["path"]
        if key not in cache:
            if len(cache)>=32:
                e["live"]=dict(status="Limite de 32 vérifications locales atteinte.")
                continue
            cache[key]=check(s,registry)
        e["live"]=cache[key]

