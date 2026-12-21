import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from flask import Flask, abort, request, render_template, redirect, Response
from engine import ROOT, create, ingest, save
from services import describe

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=200_000_000,MAX_FORM_PARTS=32,
                  TRUSTED_HOSTS=["localhost","127.0.0.1"])


@app.before_request
def check():
    if request.method=="POST" and request.headers.get("Origin") != request.host_url.rstrip("/"):
        abort(403)


@app.after_request
def headers(resp):
    resp.headers["Cache-Control"]="no-store"
    resp.headers["X-Content-Type-Options"]="nosniff"
    policy="default-src 'none'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    if request.endpoint in ("index","upload","status"):
        policy+="; script-src 'self'; connect-src http://127.0.0.1:8767"
    resp.headers["Content-Security-Policy"]=policy
    return resp


def inventory():
    path=ROOT/"inventory.list"
    return json.loads(path.read_text()) if path.exists() else []


def captures():
    path=ROOT/"captures.list"
    return json.loads(path.read_text()) if path.exists() else {"ram":[],"network":[]}


def home(error=None):
    snapshots=ROOT/"snapshots.list"
    recent=sorted(ROOT.glob("*.summary"),key=lambda p:p.stat().st_mtime,reverse=True)
    return render_template("home.html",cases=[json.loads(p.read_text()) for p in recent[:100]],
                           snapshots=json.loads(snapshots.read_text()) if snapshots.exists() else {},
                           images=inventory(),captures=captures(),year=datetime.now(timezone.utc).year,error=error)


@app.get("/")
def index():
    return home()


@app.errorhandler(413)
def too_large(e):
    return home("Import trop volumineux. Maximum 200 Mo par envoi."),413


@app.post("/capture")
def capture():
    mode=request.form.get("mode")
    image=request.form.get("image")
    system=request.form.get("system","")
    if mode not in ("network","ram") or image not in captures()[mode]:
        return home("Capture indisponible dans le dépôt."),400
    if mode=="ram" and system not in ("windows","linux"):
        return home("Choisis Windows ou Linux."),400
    if request.form.get("consent")!="yes":
        return home("Confirme le stockage local du rapport."),400
    ident=create(datetime.now(timezone.utc).year,0)["id"]
    job=ROOT/(ident+".request")
    tmp=job.with_suffix(".new")
    tmp.write_text(json.dumps(dict(mode=mode,image=image,system=system)))
    tmp.replace(job)
    return redirect("/job/"+ident)


@app.post("/import")
def upload():
    year=request.form.get("year",type=int)
    offset=request.form.get("offset",type=int)
    if year is None or offset is None or not 1970<=year<=2100 or not -840<=offset<=840:
        return home("Année ou décalage UTC incorrect."),400
    case=create(year,offset)
    if "image" in request.form:
        image=request.form["image"]
        if image not in inventory():
            return home("Image indisponible dans le dépôt."),400
        job=ROOT/(case["id"]+".request")
        tmp=job.with_suffix(".new")
        tmp.write_text(json.dumps(dict(image=image,year=year,offset=offset)))
        tmp.replace(job)
        return redirect("/job/"+case["id"])
    files=request.files.getlist("logs")
    if not 1<=len(files)<=16:
        return home("Sélectionner de 1 à 16 journaux."),400
    with TemporaryDirectory() as tmp:
        for f in files:
            path=Path(tmp)/"upload"
            f.save(path)
            ingest(case,path,Path(f.filename or "journal").name[:180],year,offset)
    if not case["events"]:
        return home("Aucun événement reconnu. Vérifie le format, l’encodage et les horodatages. Les CSV de démonstration ne sont pas acceptés."),422
    return redirect("/c/"+save(case))


def validate(ident):
    if not re.fullmatch("[a-f0-9]{32}",ident):
        abort(404)


@app.get("/job/<ident>")
def status(ident):
    validate(ident)
    path=ROOT/(ident+".done")
    if path.exists():
        result=json.loads(path.read_text())
        if "id" in result:
            return redirect("/c/"+result["id"])
        return home("Échec de l’analyse — "+result["error"]),422
    if not any(path.with_suffix(s).exists() for s in (".running",".request")):
        abort(404)
    return render_template("wait.html")


def read(ident):
    validate(ident)
    path=ROOT/(ident+".json")
    if not path.exists():
        abort(404)
    return json.loads(path.read_bytes())


def public(ip):
    if not ip:
        return False
    addr=ipaddress.ip_address(ip)
    return addr.version==4 and addr.is_global and not addr.is_multicast


@app.get("/c/<ident>")
def view(ident):
    case=read(ident)
    mode=request.args.get("export")
    if mode=="json":
        return Response(json.dumps(case,ensure_ascii=False),mimetype="application/json",
                        headers={"Content-Disposition":f"attachment; filename=trace-{ident}.json"})
    report=mode=="html"
    query="" if report else request.args.get("q","")[:120].lower()
    events=[(i,e) for i,e in enumerate(case["events"],1)
            if not query or query in " ".join(map(str,e.values())).lower()]
    page=max(1,request.args.get("page",1,type=int))
    subset=events if report else events[(page-1)*100:page*100]
    alerts=case["alerts"]
    if "analysis" in case:
        groups=case["analysis"]["tables"]
        for group in groups:
            rows=[r for r in group["rows"] if not query or query in " ".join(map(str,r)).lower()]
            group["total"]=len(rows)
            group["rows"]=rows if report else rows[(page-1)*100:page*100]
        total=max((g["total"] for g in groups),default=0)
    html=render_template("analysis.html" if "analysis" in case else "case.html",c=case,events=subset,report=report,
                         total=total if "analysis" in case else len(events),page=page,q=query,public=public,describe=describe,
                         alerts=alerts if report else alerts[:100])
    if report:
        return Response(html,mimetype="text/html",headers={"Content-Disposition":f"attachment; filename=trace-{ident}.html"})
    return html

