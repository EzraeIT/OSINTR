import unittest
from typing import Any
from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import hermetic_infrastructure_kwargs
from osintr.sources.http_client import _resolve_public
import socket
from unittest.mock import patch

HTML='<html><head><meta name="robots" content="noindex,nofollow"></head><body>Area clienti arbitraggio crypto rendimento garantito 20% al mese</body></html>'
class Resp:
    def __init__(s,status=200,text=HTML): s.status=status; s.ok=status<400; s.text=text; s.content=text.encode(); s.body=text.encode(); s.headers={}; s.error='' if status else 'timeout'; s.url='https://esempio.com/'
    def json(s): raise ValueError('no')
class Http:
    def __init__(s): s.urls=[]
    def get(s,url,headers=None,params=None):
        s.urls.append(url)
        if url in ('https://esempio.com','https://www.esempio.com'): return Resp()
        return Resp(404,'')
    def post(s,url,data=None,headers=None,params=None,json=None): return Resp(404,'')

class R0143(unittest.TestCase):
    def test_homepage_presto_e_snapshot_sospetto(self):
        http=Http(); snaps=[]
        services=ScannerServices(infrastructure=InfrastructureSources(http=http,config=InfrastructureConfig(),**hermetic_infrastructure_kwargs()),http=http,partial_snapshot=lambda d: snaps.append(d))
        out=DomainScanner(services).scan(Target(raw='esempio.com',normalized='esempio.com',target_type=TargetType.DOMAIN))
        self.assertIn('https://esempio.com',http.urls[:6])
        # Snapshot del gruppo iniziale (inizio + 9 fonti precoci, in
        # ordine di completamento parallelo): l'homepage deve gia'
        # rendere SOSPETTO uno di questi, senza dipendere da quale
        # fonte finisce prima (race emersa coi doppi ermetici v0.18.5).
        self.assertTrue(any(s.get('verdict',{}).get('verdict')=='SOSPETTO' for s in snaps[:10]), [s.get('verdict') for s in snaps[:10]])
    def test_fallback_www(self):
        class H(Http):
            def get(s,url,headers=None,params=None):
                s.urls.append(url)
                return Resp() if url=='https://www.esempio.com' else Resp(0,'')
        infra=InfrastructureSources(http=H(),config=InfrastructureConfig(),**hermetic_infrastructure_kwargs())
        r=infra.http_fingerprint('esempio.com')
        self.assertEqual(r.status.status,'ok'); self.assertTrue(r.data['fallback_used']); self.assertEqual(len(r.data['attempts']),2)
    def test_ipv4_prima(self):
        answers=[(socket.AF_INET6,0,0,'',('2606:4700::1',443,0,0)),(socket.AF_INET,0,0,'',('93.184.216.34',443))]
        with patch('osintr.sources.http_client.socket.getaddrinfo',return_value=answers):
            self.assertEqual(_resolve_public('esempio.com',443)[0][1],'93.184.216.34')
if __name__=='__main__': unittest.main()
