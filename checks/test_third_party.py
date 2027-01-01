import json, pathlib, shutil, tempfile, unittest
from third_party import Invalid, verify
ROOT=pathlib.Path(__file__).resolve().parents[1]
class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=pathlib.Path(cls.tmp.name)
        shutil.copytree(ROOT/"vendor",cls.root/"vendor")
        (cls.root/"checks").mkdir()
        for name in ["checks/registry-policy.json","Cargo.lock","THIRD-PARTY.tsv"]:
            shutil.copyfile(ROOT/name,cls.root/name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def reject(self,rel,edit):
        p=self.root/rel
        original=p.read_bytes()
        try:
            p.write_bytes(edit(original))
            with self.assertRaises(Invalid): verify(self.root)
        finally: p.write_bytes(original)
    def test_foldhash_text_must_be_original(self):
        self.reject("vendor/foldhash-0.2.0/LICENSE",lambda b:b+b" ")
    def test_no_wider_zlib_license(self):
        def broader(b):
            p=json.loads(b)
            next(r for r in p["packages"] if r["name"]=="equivalent")["selected"]="Zlib"
            return json.dumps(p).encode()
        self.reject("checks/registry-policy.json",broader)
    def test_unicode_obligation_cannot_be_dropped(self):
        def narrower(b):
            p=json.loads(b)
            next(r for r in p["packages"] if r["name"]=="unicode-ident")["selected"]="MIT"
            return json.dumps(p).encode()
        self.reject("checks/registry-policy.json",narrower)
    def test_unknown_vendor_member_refused(self):
        extra=self.root/"vendor/foldhash-0.2.0/extra"
        try:
            extra.write_bytes(b"test")
            with self.assertRaises(Invalid): verify(self.root)
        finally: extra.unlink(missing_ok=True)
    def test_clean_inventory(self):
        self.assertEqual(verify(self.root),(18,915))
if __name__=="__main__": unittest.main()
