from flawless.models.common import ResourceRef, ResourceType, SnapshotSource
from flawless.models.finding import Auditor, AuditResult, Category, Finding, Severity


def _make_finding(
    *,
    rule_id: str = "IAM-001",
    severity: Severity = Severity.LOW,
    resource: ResourceRef | None = None,
    description: str = "Allows wildcard action",
    evidence: dict[str, object] | None = None,
    discriminator: str = "",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        description=description,
        category=Category.IAM,
        auditor=Auditor.IAM,
        remediation="Restrict actions and resources",
        source=SnapshotSource.STATIC,
        resource=resource or ResourceRef(type=ResourceType.IAM_ROLE, id="deploy-bot"),
        evidence=evidence if evidence is not None else {},
        discriminator=discriminator,
        title="Wildcard IAM policy",
    )


def test_severity_rank_ordering() -> None:
    assert (
        Severity.INFO.rank
        < Severity.LOW.rank
        < Severity.MEDIUM.rank
        < Severity.HIGH.rank
        < Severity.CRITICAL.rank
    )


def test_fingerprint_is_deterministic() -> None:
    a = _make_finding()
    b = _make_finding()

    assert a.fingerprint == b.fingerprint
    assert len(a.fingerprint) == 64


def test_fingerprint_ignores_description_and_evidence() -> None:
    a = _make_finding(description="AWS SERVICE", evidence={"policy": "a"})
    b = _make_finding(description="SERVICE DOCKER", evidence={"policy": "b"})

    assert a.fingerprint == b.fingerprint


def test_fingerprint_changes_on_discriminator_or_resource() -> None:
    base = _make_finding()
    other_disc = _make_finding(discriminator="Discriminator")
    other_res = _make_finding(
        resource=ResourceRef(type=ResourceType.IAM_ROLE, id="other-role")
    )
    assert other_disc.fingerprint != base.fingerprint
    assert other_res.fingerprint != base.fingerprint


def test_audit_result_severity_counts() -> None:
    result = AuditResult(
        findings=(
            _make_finding(severity=Severity.HIGH),
            _make_finding(severity=Severity.HIGH),
            _make_finding(severity=Severity.LOW),
        )
    )
    assert result.severity_counts == {
        "info": 0,
        "low": 1,
        "medium": 0,
        "high": 2,
        "critical": 0,
    }
