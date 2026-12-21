"""Test de bout en bout dans un conteneur isolé, sans preuves personnelles."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from scapy.all import Ether, IP, IPv6, UDP, TCP, DNS, DNSQR, wrpcap, wrpcapng
import web, worker, engine, captures


def check(folder):
    worker.depot=folder/"evidence"
    worker.depot.mkdir()
    web.ROOT=worker.ROOT=engine.ROOT=folder
    client=web.app.test_client()
    web.app.testing=True
    headers={"Origin":"http://localhost"}

    def submit(name,mode="network",system="",consent="yes"):
        return client.post("/capture",headers=headers,data=dict(image=name,mode=mode,system=system,consent=consent))

    def report(response):
        assert response.status_code==302
        worker.cycle()
        status=client.get(response.location)
        assert status.status_code==302,status.data[:300]
        assert client.get(status.location).status_code==200
        assert client.get(status.location+"?export=html").status_code==200
        return client.get(status.location+"?export=json").get_json()["analysis"]

    ether=Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")
    packets=[ether/IP(src="192.0.2.1",dst="192.0.2.2")/TCP(dport=i,flags="S") for i in range(80,100)]
    packets.append(ether/IPv6(src="2001:db8::1",dst="2001:db8::2")/UDP(dport=53)/DNS(qd=DNSQR(qname="demo.invalid")))
    wrpcap(str(worker.depot/"test.pcap"),packets)
    wrpcapng(str(worker.depot/"test.pcapng"),packets)
    ram=worker.depot/"sample.mem"
    ram.write_bytes(bytes(65536))
    with TemporaryDirectory() as cache:
        rows,error=captures.read_plugin(ram,"frameworkinfo.FrameworkInfo",cache)
        assert rows and not error,(rows,error)
    worker.cycle()
    assert client.get("/").status_code==200
    assert submit("../sample.mem","ram","windows").status_code==400
    assert submit("test.pcap",consent="").status_code==400
    assert submit("sample.mem","ram","other").status_code==400
    for ext in ("pcap","pcapng"):
        a=report(submit("test."+ext))
        assert a["metrics"]=={"Paquets lus":21,"Flux directionnels":21,"Requêtes DNS":1},a
        assert len(a["signals"])==1
        assert a["tables"][1]["rows"][0][1]=="demo.invalid."
    for system in ("windows","linux"):
        with patch.object(captures,"read_plugin",side_effect=[([{"PID":"45","Name":"demo"}],""),([],"indisponible"),([{"PID":"45","Path":"/tmp/demo.so"}],"")]):
            a=report(submit("sample.mem","ram",system))
            assert a["metrics"]["Processus"]==1 and a["metrics"]["Réseau en mémoire"]=="Indisponible"
            assert len(a["signals"])==1
        response=submit("sample.mem","ram",system)
        worker.cycle()
        result=client.get(response.location)
        assert result.status_code==422 and b"symboles" in result.data,result.data[:200]
    print("OK PCAP, PCAPNG, DNS, SYN, exports, RAM simulée et rejet des images invalides par Volatility")


if __name__=="__main__":
    with TemporaryDirectory() as folder:
        check(Path(folder))
