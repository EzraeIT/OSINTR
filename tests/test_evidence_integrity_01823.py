"""Integrita' evidence bundle v2/verifica offline (solo sintetici)."""
import hashlib, json, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from osintr.analysis.evidence import create_evidence_bundle, verify_evidence_bundle
from osintr.sources.http_client import HttpResponse

class FakeHttp:
    def get(self, url, headers=None, params=None):
        return HttpResponse(url=url, status=200, headers={"Server":"sintetico"}, body=b"<html>sintetico</html>")
    def request(self, url, method="GET", headers=None, data=None):
        return self.get(url, headers=headers)

def rewrite_manifest(root, mutate):
    path=root/"manifest.json"; data=json.loads(path.read_text()); mutate(data)
    raw=json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True).encode()
    path.write_bytes(raw)
    (root/"manifest.sha256").write_text(hashlib.sha256(raw).hexdigest()+"  manifest.json\n")
    return hashlib.sha256(raw).hexdigest()

class TestEvidenceIntegrity(unittest.TestCase):
    def make(self, tmp):
        bundle=create_evidence_bundle(FakeHttp(), "esempio-sintetico.example", tmp, case_ref="SINT-1", analyst="Analista")
        return bundle, Path(bundle["bundle_dir"])
    def test_v2_root_anchor_and_manifest_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle,root=self.make(tmp)
            manifest=json.loads((root/"manifest.json").read_text())
            self.assertEqual(manifest["bundle_version"],2)
            self.assertEqual(manifest["integrity"]["file_count"],len(manifest["files"]))
            check=verify_evidence_bundle(root/"manifest.json", expected_manifest_sha256=bundle["manifest_sha256"])
            self.assertTrue(check["ok"],check); self.assertTrue(check["external_anchor_checked"])
            self.assertEqual(check["integrity_root_sha256"],bundle["integrity_root_sha256"])
            bad=verify_evidence_bundle(root, expected_manifest_sha256="0"*64)
            self.assertFalse(bad["ok"])
    def test_rewritten_manifest_needs_external_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle,root=self.make(tmp)
            (root/"homepage.html").write_bytes(b"alterato")
            def fix(data):
                for e in data["files"]:
                    if e["file"]=="homepage.html":
                        e["bytes"]=8; e["sha256"]=hashlib.sha256(b"alterato").hexdigest()
                # root volutamente non aggiornata: incoerenza rilevata
            rewrite_manifest(root,fix)
            self.assertFalse(verify_evidence_bundle(root)["ok"])
            anchored=verify_evidence_bundle(root, expected_manifest_sha256=bundle["manifest_sha256"])
            self.assertFalse(anchored["ok"])
            self.assertTrue(any("ancora esterna" in p for p in anchored["problems"]))
    def test_traversal_duplicate_extra_subdir_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,root=self.make(tmp)
            (root/"extra").mkdir(); (root/"extra"/"x.txt").write_text("x")
            try: (root/"link.html").symlink_to(root/"homepage.html")
            except OSError: pass
            def mutate(data):
                data["files"].append({"file":"../fuori.txt","bytes":1,"sha256":"a"*64})
                data["files"].append(dict(data["files"][0]))
                data["files"].append("malformata")
            rewrite_manifest(root,mutate)
            check=verify_evidence_bundle(root)
            self.assertFalse(check["ok"])
            blob=" ".join(check["problems"])
            for word in ("non sicuro","duplicato","malformata","cartella extra"):
                self.assertIn(word,blob)
    def test_malformed_manifests_no_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for raw in (b"[]",b"{}",b"non-json"):
                (root/"manifest.json").write_bytes(raw)
                (root/"manifest.sha256").write_text("")
                check=verify_evidence_bundle(root)
                self.assertFalse(check["ok"]); self.assertTrue(check["problems"])
            self.assertFalse(verify_evidence_bundle(root/"assente")["ok"])
    def test_size_mismatch_and_unique_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            first,root=self.make(tmp); second,_=self.make(tmp)
            self.assertNotEqual(first["bundle_dir"],second["bundle_dir"])
            def mutate(data): data["files"][0]["bytes"]+=1
            rewrite_manifest(root,mutate)
            check=verify_evidence_bundle(root)
            self.assertFalse(check["ok"])
            self.assertTrue(any("dimensione" in p or "total_bytes" in p for p in check["problems"]))
if __name__=="__main__": unittest.main()
