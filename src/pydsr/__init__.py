"""Data-subject request orchestration.

Not legal advice. PyDSR tracks requests, deadlines and per-system outcomes
and keeps evidence; whether a request is valid, or an exception applies, is
for the controller to decide.
"""

__version__ = "0.2.0"

from .connectors import (
    SIGNATURE_HEADER,
    DsrTask,
    HttpConnector,
    RegistryOnlyConnector,
    SystemConnector,
    sign,
    verify_signature,
)
from .contract import (
    ERASURE_EXCEPTIONS,
    FINAL_OUTCOMES,
    OUTCOMES,
    REQUEST_TYPES,
    DataSubjectRequest,
    SystemResult,
    add_months,
)
from .erasure import ErasureRegistry, fingerprint, normalise
from .evidence import EvidenceLog
from .orchestrator import NotVerified, Orchestrator, RequestClosed, RunReport
from .store import RequestStore

__all__ = [
    "ERASURE_EXCEPTIONS",
    "FINAL_OUTCOMES",
    "OUTCOMES",
    "REQUEST_TYPES",
    "SIGNATURE_HEADER",
    "DataSubjectRequest",
    "DsrTask",
    "ErasureRegistry",
    "EvidenceLog",
    "HttpConnector",
    "NotVerified",
    "Orchestrator",
    "RegistryOnlyConnector",
    "RequestClosed",
    "RequestStore",
    "RunReport",
    "SystemConnector",
    "SystemResult",
    "__version__",
    "add_months",
    "fingerprint",
    "normalise",
    "sign",
    "verify_signature",
]
