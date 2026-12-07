from datetime import datetime, timezone

import pytest

from pydsr import DataSubjectRequest

T0 = datetime(2026, 12, 7, 10, tzinfo=timezone.utc)
KEY = b"0123456789abcdef-test-key"


@pytest.fixture
def erasure_request():
    req = DataSubjectRequest(
        request_type="erasure",
        subject_id="sub_12345",
        identifiers={"email": "Ada@Example.com"},
        systems=["PyCustomerHub", "Squid-CRM", "PyReverseETL"],
        received_at=T0,
        request_id="dsr_12345",
    )
    req.verify(True)
    return req


class Fixed:
    def __init__(self, answer):
        self.answer = answer
        self.tasks = []

    def handle(self, task):
        self.tasks.append(task)
        return self.answer(task) if callable(self.answer) else dict(self.answer)
