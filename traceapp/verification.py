"""Intégration sur le volume éphémère de Dockerfile.test."""
import io
import json
from pathlib import Path
from web import app
from engine import ROOT
import worker

app.testing=True
client=app.test_client()
origin={"Origin":"http://localhost"}


def post(data):
    return client.post("/import",data={"year":"2026","offset":"60",**data},headers=origin)


def case(resp):
    assert resp.status_code==302,resp.status_code
    url=resp.location
    assert client.get(url).status_code==200
    assert client.get(url+"?export=html").status_code==200
    return client.get(url+"?export=json").get_json()


assert not list(ROOT.glob("*.summary")), "Utiliser un dossier de test vide"
assert client.post("/import").status_code==403
assert client.get("/").status_code==200
assert post({"logs":(io.BytesIO(b"x,y,z\n1,2,3"),"demo.csv")}).status_code==422
p=Path("/evidence/system.evtx")
with p.open("rb") as f:
    c=case(post({"logs":(f,p.name)}))
    assert len(c["events"])==1601
    assert c["sources"][0]["sha256"]=="ccb83cfefc9038017224cd97b800b66e248fe14529649ddf47907e5a2021449e"
print("EVTX et exports validés")
xml=b"""<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<EventID>4625</EventID><Channel>Security</Channel><Computer>poste</Computer>
<TimeCreated SystemTime="2026-01-02T08:01:00Z"/></System><EventData>
<Data Name="TargetUserName">ana</Data><Data Name="IpAddress">::ffff:192.0.2.5</Data>
</EventData></Event></Events>"""
logs="\n".join(f"Jan  2 09:0{i}:00 lab sshd[2]: {verb} password for {user} from 192.0.2.2 port 456" for i,(verb,user) in enumerate(
    [("Failed","ana"),("Failed","ana"),("Failed","ana"),("Failed","fred"),("Failed","tom"),("Accepted","ana")]))
journal=json.dumps({"__REALTIME_TIMESTAMP":"1767355500000000","_HOSTNAME":"lab","MESSAGE":"<script>test</script>"})
r=post({"logs":[(io.BytesIO(xml),"sec.xml"),(io.BytesIO(logs.encode()),"auth.log"),(io.BytesIO(journal.encode()),"journal.json")]})
c=case(r)
assert len(c["alerts"])==3 and c["alerts"][0]["level"]=="Haute"
assert c["events"][0]["time"].startswith("2026-01-02T08:00")
assert any(e["ip"]=="192.0.2.5" and e["kind"]=="Échec" for e in c["events"])
assert b"&lt;script&gt;" in client.get(r.location+"?export=html").data
print("XML, syslog, JSON, corrélations et échappement validés")
worker.cycle()
for image in ["lab.qcow2","lab.vmdk","lab.ova","snap.qcow2"]:
    job=post({"image":image})
    assert job.status_code==302
    assert client.get(job.location).status_code==200
    worker.cycle()
    c=case(client.get(job.location))
    assert c["events"] and c["events"][0]["user"]=="ana",c["warnings"]
    print(image,"OK")
assert client.get("/").status_code==200

