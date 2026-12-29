import json,tempfile,unittest
from pathlib import Path
from backup_integrity.core import *
class BackupTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name)/"src";self.root.mkdir();(self.root/"a.txt").write_text("alpha")
  self.man=Path(self.t.name)/"m.json";write_manifest(self.root,self.man)
 def test_verify_clean_and_deltas(self):
  self.assertEqual(verify(self.root,self.man),{"missing":[],"changed":[],"new":[]})
  (self.root/"a.txt").write_text("beta")
  (self.root/"new").write_text("n")
  self.assertEqual(verify(self.root,self.man),{"missing":[],"changed":["a.txt"],"new":["new"]})
  (self.root/"a.txt").unlink()
  self.assertEqual(verify(self.root,self.man),{"missing":["a.txt"],"changed":[],"new":["new"]})
 def test_tamper_detected(self):
  m=json.loads(self.man.read_text());m["files"][0]["sha256"]="0"*64;self.man.write_text(json.dumps(m))
  with self.assertRaises(ManifestError):load_manifest(self.man)
 def test_traversal_rejected(self):
  m=json.loads(self.man.read_text());m["files"][0]["path"]="../escape";m["integrity_sha256"]=payload_digest({"format":m["format"],"files":m["files"]});self.man.write_text(json.dumps(m))
  with self.assertRaises(ManifestError):restore_preview(self.root,self.man)
 def test_symlink_restore_rejected(self):
  outside=Path(self.t.name)/"outside";outside.mkdir();(self.root/"link").symlink_to(outside,target_is_directory=True)
  m={"format":"backup-integrity-manifest-v1","files":[{"path":"link/evil","sha256":"a"*64,"size":1}]};m["integrity_sha256"]=payload_digest(m);self.man.write_text(json.dumps(m))
  with self.assertRaises(ManifestError):restore_preview(self.root,self.man)
 def test_preview_dry_run(self):
  self.assertEqual(restore_preview(self.root,self.man)[0]["status"],"present")
if __name__=="__main__":unittest.main()
