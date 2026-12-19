import argparse
import json
from pathlib import Path
from .evidence import inspect_artifact, load_envelope
from .store import Ledger


def main():
    parser=argparse.ArgumentParser(prog="release-replay")
    parser.add_argument("--db",default="replay.sqlite3")
    sub=parser.add_subparsers(dest="action",required=True)
    scan=sub.add_parser("inspect",help="record read-only installer preflight")
    scan.add_argument("file",type=Path)
    scan.add_argument("--project",required=True)
    scan.add_argument("--version",required=True)
    scan.add_argument("--source",required=True)
    scan.add_argument("--sha256")
    scan.add_argument("--require-signature",action="store_true")
    ingest=sub.add_parser("import-receipt",help="attach a trusted isolated run by exact digest")
    ingest.add_argument("file",type=Path)
    keyboard=sub.add_parser("import-keyboard",help="link a Focus Trail report to the selected exact revision")
    keyboard.add_argument("file",type=Path)
    keyboard.add_argument("--project",required=True)
    keyboard.add_argument("--version",required=True)
    keyboard.add_argument("--sha256",required=True)
    refresh=sub.add_parser("discover",help="find the latest stable release metadata without downloading an installer")
    refresh.add_argument("--project",required=True)
    refresh.add_argument("--repo",required=True)
    refresh.add_argument("--asset",required=True)
    sub.add_parser("list",help="print the current portfolio")
    serve=sub.add_parser("serve",help="serve read-only dashboard on loopback")
    serve.add_argument("--port",type=int,default=4187)
    args=parser.parse_args()
    try:
        db=Ledger(args.db)
        if args.action=="serve":
            from .web import serve_dashboard
            serve_dashboard(db,args.port)
            return 0
        if args.action=="discover":
            from .github import discover
            data=discover(args.project,args.repo,args.asset)
            db.record_discovery(data)
            print(json.dumps(data,indent=2))
            return 0
        if args.action=="list":
            print(json.dumps(db.portfolio(),indent=2))
            return 0
        if args.action=="inspect":
            data=inspect_artifact(args.file,args.project,args.version,args.source,args.sha256,args.require_signature)
            db.record(data)
            print(json.dumps(data,indent=2))
            return {"pass":0,"fail":1,"review":3}[data["verdict"]]
        if args.action=="import-keyboard":
            data=db.link_keyboard(args.project,args.version,args.sha256,load_envelope(args.file))
            print(json.dumps(data,indent=2))
            return 0 if data["passing"]==data["total"] else 1
        data=db.import_receipt(load_envelope(args.file))
        print(json.dumps(data,indent=2))
        return {"pass":0,"fail":1,"incomplete":3}[data["verdict"]]
    except (OSError,ValueError) as exc:
        parser.exit(2,f"{exc}\n")


if __name__=="__main__":
    raise SystemExit(main())
