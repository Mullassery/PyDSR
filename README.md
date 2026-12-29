# PyDSR

<!-- badges:start -->
[![PyPI Version](https://img.shields.io/pypi/v/pydsr?logo=pypi&logoColor=white)](https://pypi.org/project/pydsr/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/pydsr?label=downloads%2Fmonth&logo=pypi&logoColor=white)](https://pypistats.org/packages/pydsr)
[![Python Versions](https://img.shields.io/badge/python-3.9%2B-blue?logo=python&logoColor=white)](https://pypi.org/project/pydsr/)
[![License](https://img.shields.io/github/license/Mullassery/PyDSR)](https://github.com/Mullassery/PyDSR/blob/main/LICENSE)

[![CI](https://github.com/Mullassery/PyDSR/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mullassery/PyDSR/actions/workflows/ci.yml)

[![GitHub Stars](https://img.shields.io/github/stars/Mullassery/PyDSR?style=social)](https://github.com/Mullassery/PyDSR/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/Mullassery/PyDSR?style=social)](https://github.com/Mullassery/PyDSR/forks)
[![Last Commit](https://img.shields.io/github/last-commit/Mullassery/PyDSR)](https://github.com/Mullassery/PyDSR/commits/main)
[![Open Issues](https://img.shields.io/github/issues/Mullassery/PyDSR)](https://github.com/Mullassery/PyDSR/issues)
<!-- badges:end -->

Data-subject request orchestration for the [Mullassery MarTech stack](https://github.com/Mullassery/Mullassery), usable on its own.

A request is recorded once and sent to every system that holds the person's data. Each system acts on its own data and reports one outcome. PyDSR does the rest:

- tracks the GDPR deadline
- retries systems that failed
- keeps a tamper-evident evidence log
- for erasure, tombstones the person's identifiers so they cannot come back through a warehouse refresh, a reverse-ETL replay, an old dead-letter queue or a CRM import

> **Not legal advice.** PyDSR records requests, deadlines, outcomes and evidence. It does not decide whether a request is valid, whether identity verification is sufficient, or whether an exception applies. Those are decisions for the controller. A completed request is not a compliance finding.

## What is tested

**Well**: automated tests run the real code, including failures, against the real database or service it needs. **Partly**: only some paths are tested, or a local stand-in replaces the outside service. **No**: no automated test runs it. Try anything not marked **Well** with your own setup before you rely on it.

| Area | Tested | How | Not tested |
|---|---|---|---|
| Requests, deadlines, extensions, retries | **Well** | Unit tests, and the real PyCustomerHub and PyOutreach | No known gap |
| Erasure list and restrictions | **Well** | The same people are recognised by PyReverseETL, PyTagShield and PyOutreach | People known to a system only under a scrambled id: add that id to the request, or for PyCustomerHub set `PCH_PYTAGSHIELD_SALT` there |
| Signed requests to other systems | **Well** | Real signatures over HTTP | Squid-CRM and Voxora-Studio in one run with the others |
| Evidence log | **Partly** | Changes and removed entries in the middle are found | Entries cut from the end are not noticed |
| Systems that only read the list | **Well** | With `confirm_url`, `pending` until the real PyTagShield has loaded the list, over HTTP | Without `confirm_url`, it is `done` once the list is written, whether or not the system has read it |

Last checked: 2026-12-28.

## Install

```bash
pip install pydsr                 # no runtime dependencies, Python 3.9+
pip install 'pydsr[registry]'     # also derive systems from pyprivacycore declarations
```

## The `dsr.v1` contract

```json
{
  "schema": "dsr.v1",
  "request_id": "dsr_12345",
  "subject_id": "sub_12345",
  "request_type": "erasure",
  "status": "received",
  "received_at": "2026-12-07T10:00:00Z",
  "verification_status": "verified",
  "jurisdiction": "EU",
  "deadline_at": "2027-01-07T10:00:00Z",
  "systems": ["PyCustomerHub", "Squid-CRM", "PyReverseETL"]
}
```

The JSON Schemas are in [`src/pydsr/schemas`](src/pydsr/schemas).

**Request types:**

| Request type | Right |
|---|---|
| `access` | Art. 15 |
| `rectification` | Art. 16 |
| `erasure` | Art. 17 |
| `restriction` | Art. 18 |
| `portability` | Art. 20 |
| `objection` | Art. 21 |
| `automated_decision_review` | Art. 22 |

**Deadlines:**

- The deadline is one calendar month from receipt (Art. 12(3)). Month ends clamp, so 31 January plus one month is 28 February.
- `extend(months, reason)` adds one or two further months.
- An extension needs a reason, must be decided within the first month, and can be made only once.

**Lifecycle:**

- **Verification:** a request is processed only after `verification_status` is `verified`. Otherwise `run` raises `NotVerified`.
- **Rejection:** `reject(reason)` needs a reason (Art. 12(4)).
- **Status:** `received` → `in_progress` → `completed` or `completed_with_exceptions`.

## Per-system outcomes

| Outcome | Meaning |
|---|---|
| `done` | Carried out. Access and portability answers include `data`. |
| `not_found` | The system holds no data for the subject. |
| `exception` | Not carried out. `exception_ground` must be an Art. 17(3) ground (`freedom_of_expression`, `legal_obligation`, `public_interest_health`, `archiving_research`, `legal_claims`) or `other:<code>`. |
| `restricted` | Processing was restricted instead of the data being erased. |
| `pending` | Accepted. The system reports later through `Orchestrator.record_result`. |
| `failed` | Retried on the next `run`. |

How outcomes are handled:

- **Exceptions need a ground.** An `exception` without a valid ground is recorded as `failed`.
- **Bad answers fail one system only.** If a connector raises an error or returns an unknown outcome, that system is marked `failed` and the other systems are not affected.
- **Finished systems are not re-run.** `run` sends the request again only to systems without a final outcome.

## Sending tasks to systems

`HttpConnector` sends each system a `dsr-task.v1` as JSON:

- **Signature header:** `X-DSR-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>." + body>`.
- **Checking on the receiving side:** the receiver calls `verify_signature(secret, header, body)`. It rejects signatures older than 5 minutes.
- **Transport:** plain http is allowed only to localhost. Tasks carry identifiers, so all other traffic must use https.
- **Receiver example:** see [`examples/receiver.py`](examples/receiver.py).

Any object with `handle(task) -> dict` is a connector, so systems in the same process can be called directly.

## Erasure registry

```python
from pydsr import ErasureRegistry
erased = ErasureRegistry("erasure.db", key=os.environ["PYDSR_ERASURE_KEY"])
erased.is_erased("email", "ada@example.com")
kept, dropped = erased.filter(rows, lambda r: {"email": r["email"]})   # before any import
```

How tombstones work:

- **When they are written.** For an erasure request, tombstones are written before the request is sent to any system, so copies flowing back in during processing are already suppressed.
- **What is stored.** Tombstones hold `HMAC-SHA256(key, "<kind>:<normalised value>")`, not identifiers. Emails are lowercased; phone numbers keep their digits and a leading `+`.
- **Checking from other languages.** Any language can compute the same fingerprint. Systems written in Rust or SQL can check an `export()` list locally.
- **Keeping the key.** Store the key in your secret manager. Without the key, fingerprints cannot be checked, and they cannot be reversed by guessing common emails.
- **Releasing a tombstone.** `release(kind, value)` removes a tombstone, for example when the person later asks to become a customer again.

### Restrictions and objections

The same registry file records Art. 18 restrictions and Art. 21 objections, by the same keyed fingerprints, so systems that never receive a task can still leave the person out:

```python
erased.restrict({"email": "ada@example.com"}, "dsr_7", scopes=["all"])            # Art. 18
erased.restrict({"email": "bob@example.com"}, "dsr_8", scopes=["direct_marketing"])  # Art. 21
erased.is_restricted("email", "ada@example.com", "direct_marketing")   # True: "all" covers every scope
erased.export_restrictions()   # active entries: fingerprint, kind, scope, created_at
erased.lift("email", "ada@example.com")   # Art. 18(3): tell the person first
```

- **When they are written.** `pydsr run --erasure` records them before dispatch for `restriction` (scope `all`) and `objection` (its `--scope`, default `direct_marketing`) requests.
- **Lifting.** A lift keeps the entry as history with `lifted_at`; only active entries are exported.
- **Who reads them.** PyReverseETL (`--restriction-policy`) and ClusterAudienceKit (`consented_members(restrictions=...)`) leave restricted people out of exports. PyCustomerHub and Squid-CRM keep their own restriction lists from the task they receive.

## Evidence

`EvidenceLog` is an append-only JSON Lines file in which each entry's hash covers the previous entry, so `verify()` detects edits and deletions.

Entries hold only:

- request ids
- events
- systems
- outcomes
- short codes

Values containing personal data (for example an email address) are refused, and exported data never enters the log.

The request store (`RequestStore`, SQLite) does hold identifiers and corrected values, because systems need them to act. Protect it like any other personal-data store, and purge closed requests under your own retention rule.

## CLI

```bash
pydsr new --type erasure --subject sub_12345 --id email=ada@example.com \
  --system PyCustomerHub --system Squid-CRM --system PyReverseETL
pydsr new --type access --subject sub_1 --registry privacy/ --subject-category customers   # systems from declarations
pydsr verify dsr_...                      # after identity checks
pydsr run dsr_... --connectors connectors.json --erasure erasure.db
pydsr run dsr_... --connectors connectors.json --export-to export.json   # access / portability
pydsr extend dsr_... --months 2 --reason "requests across 9 systems"
pydsr show dsr_... ; pydsr list ; pydsr overdue    # overdue exits 1 if any
pydsr evidence-verify
pydsr erased --erasure erasure.db --kind email --value ada@example.com   # exit 0 = erased
pydsr tombstones --erasure erasure.db > tombstones.json   # fingerprints only, e.g. for PyReverseETL
pydsr restrictions --erasure erasure.db > restrictions.json   # active restrictions and objections
pydsr restricted --erasure erasure.db --kind email --value ada@example.com --scope direct_marketing
pydsr lift --erasure erasure.db --kind email --value ada@example.com   # exit 1 if nothing was active
```

`connectors.json` maps each system to its endpoint, or marks it as reading the erasure registry (see [`examples/connectors.json`](examples/connectors.json)):

```json
{
  "Squid-CRM": {"url": "https://squid.internal.example/api/dsr/tasks", "secret_env": "SQUID_DSR_SECRET"},
  "PyReverseETL": {"erasure_registry": true},
  "PyTagShield": {
    "erasure_registry": true,
    "confirm_url": "https://tags.internal.example/api/v1/erasure/check",
    "token_env": "PYTAGSHIELD_TOKEN"
  }
}
```

A registry-only system receives no task. For an erasure it is `done` once the run has tombstoned the request in `--erasure`; for a restriction or objection it is `done` (`restriction_registry`) once the run has recorded it there. Without a registry it is `failed` (`no_erasure_registry`). For other request types it is `not_found`, because it keeps no store of its own to search.

**Systems that work from an exported copy** go on accepting the person's data until the copy is refreshed. PyTagShield is one. Give it a `confirm_url`:

1. `pydsr run` writes the tombstones and asks PyTagShield whether it has them. The outcome is `pending` (`erasure_list_not_loaded`).
2. Refresh the copy: `pydsr tombstones --erasure erasure.db > erased.json`.
3. `pydsr run` again. PyTagShield reads the new file and the outcome is `done` (`erasure_list_loaded`).

If the copy is refreshed on a schedule, run the request again after it. `confirm_url` can be a list, one address per instance; all must have the list. Only fingerprints are sent. `failed` (`no_checked_identifier`) means PyTagShield looks for none of the identifiers in the request: add one it checks, or extend its `erasure.identifiers`. Without a `confirm_url` for PyTagShield, `pydsr` prints a warning.

The store and evidence paths default to `pydsr.db` and `pydsr-evidence.jsonl`. Change them with `--store` and `--evidence`, or with `PYDSR_STORE` and `PYDSR_EVIDENCE`. The erasure key is read from `PYDSR_ERASURE_KEY`.

## Place in the stack

Systems that handle `dsr-task.v1` today:

| Repository | Endpoint | What it does |
|---|---|---|
| [PyCustomerHub](https://github.com/Mullassery/PyCustomerHub#data-subject-requests) | `POST /v1/dsr/tasks?tenant_id=` | Access, portability, rectification, erasure, restriction and objection. After erasure its worker drops later events that carry the erased identities. |
| [Squid-CRM](https://github.com/Mullassery/Squid-CRM#data-subject-requests) | `POST /api/dsr/tasks?workspace_id=` | Access, portability, rectification, hard erasure, restriction and objection. After erasure, creating a person with an erased email or phone fails with 409. |
| [Voxora-Studio](https://github.com/Mullassery/Voxora-Studio#data-subject-requests-from-pydsr) | `POST /api/v1/dsr/tasks?tenant_id=` | Access, portability, rectification, erasure of contacts, calls, transcripts and recording references, restriction and objection. Recordings held by the telephony provider are reported as `pending` with their ids, for deletion at the provider. |

Systems that check the erasure registry without receiving tasks:

| Repository | How |
|---|---|
| [PyReverseETL](https://github.com/Mullassery/PyReverseETL) | Its `--erasure-policy` reads this registry. Records of erased people are not exported, are never dead-lettered, and are purged from the dead-letter queue. |
| [PyTagShield](https://github.com/Mullassery/PyTagShield#erasure-pydsr) | Reads the JSON export (`pydsr tombstones`). Events of erased people are dropped at collection and before every delivery attempt. `confirm_url` tells PyDSR when it has the list. |

[StatGuardian](https://github.com/Mullassery/StatGuardian#privacy-declarations) checks coverage: `statguardian privacy dsr-coverage` lists declared systems that have no connector and do not read the registry, and requests that leave out a declared system.

Not covered yet:

- **ClusterAudienceKit** computes segments but stores nothing itself; erase segment outputs where the deployment keeps them.
- **Backups, Kafka topic retention and object storage** are outside every endpoint above. Tombstones stop erased people from coming back through replays.

Related packages:

- [PyPrivacyCore](https://github.com/Mullassery/PyPrivacyCore): processing declarations, which `--registry` reads to list the systems.
- [PyConsent](https://github.com/Mullassery/PyConsent): consent withdrawal. It is separate from erasure and processed separately.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]' ruff
.venv/bin/pytest && .venv/bin/ruff check .
```

Licensed under Apache-2.0.
