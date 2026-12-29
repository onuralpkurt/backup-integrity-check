import hashlib, hmac, json, os
from pathlib import Path, PurePosixPath

class ManifestError(ValueError): pass

def file_hash(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
    return h.hexdigest()

def safe_rel(value):
    if not isinstance(value,str) or not value or "\\" in value: raise ManifestError("invalid relative path")
    p=PurePosixPath(value)
    if p.is_absolute() or any(x in ("..","") for x in p.parts) or p.as_posix()!=value: raise ManifestError("unsafe relative path")
    return value

def payload_digest(payload):
    raw=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()

def create_manifest(root):
    root=Path(root).resolve(strict=True); entries=[]
    for p in sorted(root.rglob("*")):
        if p.is_symlink(): raise ManifestError(f"symlink not allowed in source tree: {p}")
        if p.is_file():
            rel=p.relative_to(root).as_posix(); safe_rel(rel)
            entries.append({"path":rel,"sha256":file_hash(p),"size":p.stat().st_size})
    payload={"format":"backup-integrity-manifest-v1","files":entries}
    return {**payload,"integrity_sha256":payload_digest(payload)}

def write_manifest(root,out):
    m=create_manifest(root); Path(out).write_text(json.dumps(m,indent=2,sort_keys=True)+"\n",encoding="utf-8"); return m

def load_manifest(path):
    try: m=json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError,UnicodeError,json.JSONDecodeError) as e: raise ManifestError(f"cannot read manifest: {e}")
    if not isinstance(m,dict) or m.get("format")!="backup-integrity-manifest-v1" or not isinstance(m.get("files"),list): raise ManifestError("unsupported or malformed manifest")
    entries=[]; seen=set()
    for e in m["files"]:
        if not isinstance(e,dict): raise ManifestError("malformed entry")
        rel=safe_rel(e.get("path")); digest=e.get("sha256"); size=e.get("size")
        if rel in seen or not isinstance(digest,str) or len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest) or not isinstance(size,int) or size<0: raise ManifestError("invalid or duplicate entry")
        seen.add(rel); entries.append({"path":rel,"sha256":digest,"size":size})
    payload={"format":m["format"],"files":entries}
    if not isinstance(m.get("integrity_sha256"),str) or not hmac.compare_digest(m["integrity_sha256"],payload_digest(payload)): raise ManifestError("manifest integrity check failed")
    return payload

def verify(root,manifest):
    root=Path(root).resolve(strict=True); entries=load_manifest(manifest); expected={e["path"]:e for e in entries["files"]}; actual={}
    for p in root.rglob("*"):
        if p.is_symlink(): continue
        if p.is_file(): actual[p.relative_to(root).as_posix()]=p
    missing=sorted(set(expected)-set(actual)); new=sorted(set(actual)-set(expected)); changed=[]
    for rel in sorted(set(expected)&set(actual)):
        if file_hash(actual[rel])!=expected[rel]["sha256"]: changed.append(rel)
    return {"missing":missing,"changed":changed,"new":new}

def restore_preview(root,manifest):
    root=Path(root).resolve(strict=True); entries=load_manifest(manifest); rows=[]
    for e in entries["files"]:
        rel=safe_rel(e["path"]); target=root.joinpath(*PurePosixPath(rel).parts)
        # Resolve existing ancestors (including dangling symlinks); reject any link escape.
        cursor=root
        for part in PurePosixPath(rel).parts:
            cursor=cursor/part
            if cursor.is_symlink(): raise ManifestError(f"symlink in restore path: {rel}")
        resolved=target.resolve(strict=False)
        if not resolved.is_relative_to(root): raise ManifestError(f"restore path escapes root: {rel}")
        rows.append({"path":rel,"status":"present" if target.exists() else "would-create","sha256":e["sha256"]})
    return rows
