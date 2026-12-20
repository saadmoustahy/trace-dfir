import unittest
from xml.etree import ElementTree as ET

from traceapp.engine import windows,correlate
from traceapp.services import describe
from service_local import family

PATH = r"C:\Program Files\Example\agent.exe"


def ev(code,fields,channel="System",provider="Service Control Manager",host="lab",time="11:00:00"):
    data="".join(f'<Data Name="{k}">{v}</Data>' for k,v in fields.items())
    node=ET.fromstring(f"""<Event><System><EventID>{code}</EventID><Channel>{channel}</Channel>
      <Computer>{host}</Computer><Provider Name="{provider}"/><Security UserID="S-1-5-18"/>
      <TimeCreated SystemTime="2026-01-01T{time}Z"/></System><EventData>{data}</EventData></Event>""")
    return windows(node,123)


def install(name="Lab"):
    return ev(7045,dict(ServiceName=name,ImagePath=PATH,AccountName="LocalSystem",StartType="Auto"))


def defender(host="lab",time="11:00:00"):
    return ev(1116,{"Path":"file:_"+PATH,"Threat Name":"Test"},"Defender",
              "Microsoft-Windows-Windows Defender",host,time)


class Services(unittest.TestCase):
    def test_distinct(self):
        alerts=correlate([install(),install("Autre"),install()])
        self.assertEqual(len(alerts),3)
        self.assertEqual(alerts[0]["level"],"Moyenne")
        self.assertEqual(alerts[0]["service"]["account"],"LocalSystem")
        self.assertEqual(alerts[0]["user"],"")

    def test_verdict(self):
        service=install()
        service["live"]=dict(trusted=True,consistent=True,status="Valide")
        self.assertEqual(correlate([service])[0]["level"],"Faible")
        self.assertEqual(correlate([service,defender()])[0]["level"],"Haute")
        events=[service,defender(),ev(1,dict(Image=PATH),"Sysmon","Microsoft-Windows-Sysmon")]
        alert=correlate(events)[0]
        self.assertEqual(alert["level"],"Critique")
        self.assertIn("ID 1116",describe(alert,service))
        self.assertIn("ID 1 ",describe(alert,service))

    def test_scope(self):
        alerts=correlate([install(),defender(host="other"),defender(time="11:10:01")])
        service=next(a for a in alerts if a.get("service"))
        self.assertEqual(service["level"],"Moyenne")
        self.assertEqual(service["related"],[])

    def test_security_and_redaction(self):
        entry=ev(4697,dict(ServiceName="Lab",ServiceFileName='"'+PATH+'" --secret do-not-display',
                           ServiceAccount="LocalSystem",SubjectUserName="operateur"),"Security")
        a=correlate([entry])[0]
        self.assertIn("operateur",describe(a,entry))
        self.assertNotIn("do-not-display",str(entry))

    def test_family(self):
        a=r"C:\Program Files\WindowsApps\Example_1.2.3.4_x64__id\agent.exe"
        self.assertEqual(family(a),family(a.replace("1.2.3.4","2.0.0.1")))
        self.assertNotEqual(family(a),family(a.replace("agent.exe","other.exe")))

