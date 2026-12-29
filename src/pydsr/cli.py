"""pydsr command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from . import __version__
from .connectors import HttpConnector, RegistryOnlyConnector
from .contract import REQUEST_TYPES, DataSubjectRequest, parse_time
from .erasure import ErasureRegistry
from .evidence import EvidenceLog
from .orchestrator import NotVerified, Orchestrator, RequestClosed
from .store import RequestStore


def _out(data) -> None:
    json.dump(data, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def _systems_from_registry(paths: list[str], subject_category: str | None) -> list[str]:
    try:
        from pyprivacycore import Registry
    except ImportError as e:
        raise SystemExit("--registry needs pyprivacycore (pip install 'pydsr[registry]')") from e
    reg = Registry.load(*paths)
    return sorted({a.repository for a in reg.activities if subject_category is None or subject_category in a.data_subject_categories})


def _connectors(path: str) -> dict:
    with open(path) as f:
        cfg = json.load(f)
    out = {}
    for system, c in cfg.items():
        if c.get("erasure_registry"):
            token = None
            if c.get("token_env"):
                token = os.environ.get(c["token_env"])
                if not token:
                    raise SystemExit(f"{system}: environment variable {c['token_env']} is not set")
            out[system] = RegistryOnlyConnector(c.get("confirm_url", ()), token, float(c.get("timeout", 30)))
            if system == "PyTagShield" and not c.get("confirm_url"):
                print(
                    "warning: PyTagShield has no confirm_url; an erasure is reported done before it has loaded the list",
                    file=sys.stderr,
                )
            continue
        secret = os.environ.get(c["secret_env"], "")
        if not secret:
            raise SystemExit(f"{system}: environment variable {c['secret_env']} is not set")
        out[system] = HttpConnector(c["url"], secret, float(c.get("timeout", 30)))
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pydsr", description="Data-subject request orchestration. Not legal advice.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--store", default=os.environ.get("PYDSR_STORE", "pydsr.db"), help="request store (sqlite)")
    p.add_argument("--evidence", default=os.environ.get("PYDSR_EVIDENCE", "pydsr-evidence.jsonl"))
    sub = p.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("new", help="record a new request")
    n.add_argument("--type", required=True, choices=sorted(REQUEST_TYPES))
    n.add_argument("--subject", required=True)
    n.add_argument("--id", action="append", default=[], metavar="KIND=VALUE", help="identifier, e.g. email=a@example.com")
    n.add_argument("--system", action="append", default=[])
    n.add_argument("--registry", action="append", default=[], help="pyprivacycore declarations; adds their repositories as systems")
    n.add_argument("--subject-category", help="with --registry: only activities for this data-subject category")
    n.add_argument("--jurisdiction", default="EU")
    n.add_argument("--received-at")
    n.add_argument("--set", action="append", default=[], metavar="FIELD=VALUE", help="rectification: corrected value")
    n.add_argument("--scope", action="append", default=[], help="e.g. direct_marketing for an objection")

    for name in ("show", "verify", "fail-verification"):
        s = sub.add_parser(name)
        s.add_argument("request_id")
    sub.choices["show"].add_argument("--with-identifiers", action="store_true")

    e = sub.add_parser("extend")
    e.add_argument("request_id")
    e.add_argument("--months", type=int, required=True)
    e.add_argument("--reason", required=True)

    rj = sub.add_parser("reject")
    rj.add_argument("request_id")
    rj.add_argument("--reason", required=True)

    r = sub.add_parser("run", help="dispatch to systems (retries those not finished)")
    r.add_argument("request_id")
    r.add_argument("--connectors", required=True, help='JSON: {"System": {"url": ..., "secret_env": ...}}')
    r.add_argument("--erasure", help="erasure registry (sqlite); key from PYDSR_ERASURE_KEY")
    r.add_argument("--export-to", help="write access/portability data to this file")

    sub.add_parser("list")
    o = sub.add_parser("overdue")
    o.add_argument("--now")
    sub.add_parser("evidence-verify")

    er = sub.add_parser("erased", help="exit 0 if the identifier is tombstoned, 1 if not")
    er.add_argument("--erasure", required=True)
    er.add_argument("--kind", required=True)
    er.add_argument("--value", required=True)

    tb = sub.add_parser("tombstones", help="print the erasure registry's fingerprints as JSON")
    tb.add_argument("--erasure", required=True)

    rs = sub.add_parser("restrictions", help="print active restrictions (Art. 18) and objections (Art. 21) as fingerprints")
    rs.add_argument("--erasure", required=True)

    rd = sub.add_parser("restricted", help="exit 0 if an active restriction covers the identifier, 1 if not")
    rd.add_argument("--erasure", required=True)
    rd.add_argument("--kind", required=True)
    rd.add_argument("--value", required=True)
    rd.add_argument("--scope", help="e.g. direct_marketing; 'all' always covers it")

    lf = sub.add_parser("lift", help="lift a restriction (tell the person first, Art. 18(3))")
    lf.add_argument("--erasure", required=True)
    lf.add_argument("--kind", required=True)
    lf.add_argument("--value", required=True)
    lf.add_argument("--scope")

    args = p.parse_args(argv)
    store = RequestStore(args.store)
    evidence = EvidenceLog(args.evidence)
    try:
        if args.cmd == "new":
            systems = list(args.system)
            if args.registry:
                systems += [s for s in _systems_from_registry(args.registry, args.subject_category) if s not in systems]
            req = DataSubjectRequest(
                request_type=args.type,
                subject_id=args.subject,
                identifiers=dict(i.split("=", 1) for i in args.id),
                systems=systems,
                jurisdiction=args.jurisdiction,
                received_at=parse_time(args.received_at) or datetime.now(timezone.utc),
                rectification=dict(s.split("=", 1) for s in args.set),
                scope=args.scope,
            )
            store.save(req)
            evidence.append(request_id=req.request_id, event=f"received:{req.request_type}", count=len(systems))
            _out(req.to_dict(include_identifiers=False))
            return 0
        if args.cmd == "list":
            _out([{"request_id": r.request_id, "type": r.request_type, "status": r.status, "deadline_at": r.deadline_at} for r in store.all()])
            return 0
        if args.cmd == "overdue":
            late = store.overdue(parse_time(args.now))
            _out([{"request_id": r.request_id, "status": r.status, "deadline_at": r.deadline_at, "pending": r.pending_systems()} for r in late])
            return 1 if late else 0
        if args.cmd == "evidence-verify":
            ok, bad = evidence.verify()
            _out({"intact": ok, "first_bad_seq": bad, "entries": len(evidence.entries())})
            return 0 if ok else 1
        if args.cmd == "tombstones":
            _out(ErasureRegistry(args.erasure).export())
            return 0
        if args.cmd == "erased":
            return 0 if ErasureRegistry(args.erasure).is_erased(args.kind, args.value) else 1
        if args.cmd == "restrictions":
            _out(ErasureRegistry(args.erasure).export_restrictions())
            return 0
        if args.cmd == "restricted":
            return 0 if ErasureRegistry(args.erasure).is_restricted(args.kind, args.value, args.scope) else 1
        if args.cmd == "lift":
            lifted = ErasureRegistry(args.erasure).lift(args.kind, args.value, scope=args.scope)
            evidence.append(request_id="-", event="restriction_lifted", count=lifted)
            print("reminder: Art. 18(3) requires informing the person before a restriction is lifted", file=sys.stderr)
            _out({"lifted": lifted})
            return 0 if lifted else 1

        req = store.get(args.request_id)
        if args.cmd == "show":
            _out(req.to_dict(include_identifiers=args.with_identifiers))
            return 0
        if args.cmd in ("verify", "fail-verification"):
            req.verify(args.cmd == "verify")
            evidence.append(request_id=req.request_id, event=f"verification:{req.verification_status}")
        elif args.cmd == "extend":
            req.extend(args.months, args.reason)
            evidence.append(request_id=req.request_id, event=f"extended:{args.months}m")
        elif args.cmd == "reject":
            req.reject(args.reason)
            evidence.append(request_id=req.request_id, event="rejected")
        elif args.cmd == "run":
            erasure = ErasureRegistry(args.erasure) if args.erasure else None
            if req.request_type == "erasure" and erasure is None:
                print("warning: no --erasure registry; erased people may be re-imported by other systems", file=sys.stderr)
            if req.request_type in ("restriction", "objection") and erasure is None:
                print("warning: no --erasure registry; systems that read it will not see this restriction", file=sys.stderr)
            report = Orchestrator(_connectors(args.connectors), evidence, erasure).run(req)
            if report.exports and args.export_to:
                # Exports hold the subject's personal data: owner-only.
                fd = os.open(args.export_to, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump({"request_id": req.request_id, "systems": report.exports}, f, indent=2, default=str)
        store.save(req)
        _out(req.to_dict(include_identifiers=False))
        return 0
    except KeyError as e:
        print(f"error: no request {e}", file=sys.stderr)
        return 2
    except (ValueError, NotVerified, RequestClosed) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
