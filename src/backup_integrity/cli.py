import argparse,json,sys
from .core import write_manifest,verify,restore_preview,ManifestError
def main():
 p=argparse.ArgumentParser(prog="backup-integrity"); sub=p.add_subparsers(dest="cmd",required=True)
 a=sub.add_parser("manifest");a.add_argument("root");a.add_argument("output")
 a=sub.add_parser("verify");a.add_argument("root");a.add_argument("manifest")
 a=sub.add_parser("restore-preview");a.add_argument("root");a.add_argument("manifest")
 args=p.parse_args()
 try:
  if args.cmd=="manifest":
   m=write_manifest(args.root,args.output); print(f"Manifest written: {len(m['files'])} files")
  elif args.cmd=="verify":
   result=verify(args.root,args.manifest);print(json.dumps(result,indent=2));return 1 if any(result.values()) else 0
  else: print(json.dumps({"mode":"dry-run","actions":restore_preview(args.root,args.manifest)},indent=2))
  return 0
 except (OSError,ManifestError) as e: print(f"error: {e}",file=sys.stderr);return 2
if __name__=="__main__": raise SystemExit(main())
