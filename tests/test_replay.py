import json
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from http.server import ThreadingHTTPServer
from rr.evidence import inspect_artifact, validate_lifecycle, PHASES
from rr.store import Ledger
from rr.github import parse_release
from rr.web import handler_for


def fake_pe():
    image=bytearray(256)
    image[:2]=b"MZ"
    struct.pack_into("<I",image,60,64)
    image[64:68]=b"PE\0\0"
    struct.pack_into("<HH",image,68,0x8664,1)
    struct.pack_into("<H",image,84,32)
    struct.pack_into("<H",image,88,0x20B)
    return bytes(image)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=Ledger(self.root/"test.sqlite3")
        self.exe=self.root/"fixture.exe"
        self.exe.write_bytes(fake_pe())
        with patch("rr.evidence.windows_signature",return_value="Valid"):
            draft=inspect_artifact(self.exe,"fixture","1.0","Synthetic fixture")
            self.report=inspect_artifact(self.exe,"fixture","1.0","Synthetic fixture",draft["sha256"],True)
        self.db.record(self.report)

    def receipt(self):
        return {"schema":1,"kind":"lifecycle","project":"fixture","version":"1.0","sha256":self.report["sha256"],
                "run_id":"fixture-1","environment":"synthetic-demo","captured_at":"2026-12-19T00:00:00Z",
                "steps":[{"phase":phase,"status":"pass","detail":"Synthetic test, not a run"} for phase in PHASES]}

    def test_pe_digest_and_signature_policies(self):
        self.assertEqual(self.report["verdict"],"pass")
        self.assertEqual(self.report["architecture"],"x64")
        with patch("rr.evidence.windows_signature",return_value="NotSigned"):
            self.assertEqual(inspect_artifact(self.exe,"fixture","1.0","QA",require_signature=True)["verdict"],"fail")
            self.assertEqual(inspect_artifact(self.exe,"fixture","1.0","QA")["verdict"],"review")
        with patch("rr.evidence.windows_signature",return_value="Valid"):
            self.assertEqual(inspect_artifact(self.exe,"fixture","1.0","QA","0"*64)["verdict"],"fail")
            self.exe.write_bytes(b"MZ")
            self.assertIsNone(inspect_artifact(self.exe,"fixture","1.0","QA")["architecture"])

    def test_same_digest_required_and_evidence_is_idempotent(self):
        self.assertEqual(self.db.import_receipt(self.receipt())["verdict"],"pass")
        self.db.import_receipt(self.receipt())
        self.assertEqual(len(self.db.portfolio()[0]["lifecycle"]),1)
        with self.assertRaisesRegex(ValueError,"does not match"):
            self.db.import_receipt({**self.receipt(),"sha256":"0"*64})
        altered=self.receipt()
        altered["steps"][0]["detail"]="changed"
        with self.assertRaisesRegex(ValueError,"different evidence"):
            self.db.import_receipt(altered)

    def test_new_bytes_at_same_version_do_not_inherit_old_pass(self):
        self.db.import_receipt(self.receipt())
        self.db.record({**self.report,"sha256":"0"*64})
        portfolio=self.db.portfolio()
        self.assertEqual(len(portfolio),2)
        self.assertEqual(portfolio[0]["lifecycle"],[])
        self.assertEqual(portfolio[1]["lifecycle"][0]["verdict"],"pass")

    def test_missing_and_reordered_phases_cannot_pass(self):
        for steps in [[], list(reversed(self.receipt()["steps"]))]:
            with self.assertRaises(ValueError):
                validate_lifecycle({**self.receipt(),"steps":steps})
        record=self.receipt()
        record["steps"][0]["status"]="fail"
        with self.assertRaisesRegex(ValueError,"later phases"):
            validate_lifecycle(record)
        for step in record["steps"][1:]:
            step["status"]="not-run"
        self.assertEqual(validate_lifecycle(record)["verdict"],"fail")

    def test_keyboard_summary_rejects_false_claim_and_matches_revision(self):
        report={"version":1,"pass":True,"engine":"chromium","scenarios":[{"id":"demo","pass":False}]}
        with self.assertRaisesRegex(ValueError,"inconsistent"):
            self.db.link_keyboard("fixture","1.0",self.report["sha256"],report)
        report["pass"]=False
        self.db.link_keyboard("fixture","1.0",self.report["sha256"],report)
        keyboard=self.db.portfolio()[0]["keyboard"][0]
        self.assertEqual((keyboard["passing"],keyboard["total"]),(0,1))
        with self.assertRaisesRegex(ValueError,"does not match"):
            self.db.link_keyboard("fixture","1.0","0"*64,report)

    def test_discovery_is_not_a_preflight_and_requires_one_asset(self):
        assets=[{"id":444,"name":"demo-v1.2.3-x64.exe","size":1000,"digest":"sha256:"+self.report["sha256"]}]
        api={"id":22,"tag_name":"v1.2.3","draft":False,"prerelease":False,"assets":assets}
        data=parse_release("sample","example/tool","demo-*-x64.exe",api)
        self.db.record_discovery(data)
        self.db.record_discovery(data)
        self.assertEqual(len(self.db.discoveries()),1)
        self.assertEqual(len(self.db.portfolio()),1)
        with self.assertRaisesRegex(ValueError,"exactly one"):
            parse_release("sample","example/tool","demo-*-x64.exe",{**api,"assets":assets+assets})
        with self.assertRaisesRegex(ValueError,"stable"):
            parse_release("sample","example/tool","demo-*-x64.exe",{**api,"draft":True})

    def test_live_http_filters_and_do_not_expose_receipts_on_other_hosts(self):
        self.db.record({**self.report,"project":"second","source":"<script>unsafe</script>"})
        with ThreadingHTTPServer(("127.0.0.1",0),handler_for(self.db)) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                url=f"http://127.0.0.1:{server.server_port}"
                with urlopen(url+"/?project=second",timeout=3) as response:
                    page=response.read().decode()
                    self.assertEqual(response.headers["Cache-Control"],"no-store")
                    self.assertIn("frame-ancestors 'none'",response.headers["Content-Security-Policy"])
                self.assertIn("&lt;script&gt;unsafe",page)
                self.assertNotIn("<script>unsafe",page)
                self.assertNotIn("<span class=\"label\">fixture</span>",page)
                self.assertEqual(page.count(">Not run<"),4)
                with urlopen(url+"/api/portfolio",timeout=3) as resp:
                    self.assertEqual(len(json.load(resp)),2)
                with self.assertRaises(HTTPError) as denied:
                    urlopen(Request(url+"/api/portfolio",headers={"Host":"example.org"}),timeout=3)
                self.assertEqual(denied.exception.code,421)
                denied.exception.close()
            finally:
                server.shutdown()
                thread.join()


if __name__=="__main__":
    unittest.main()
