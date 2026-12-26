from flawless.models.finding import Severity
from flawless.models.snapshot import (
    EnvironmentSnapshot,
    IngressRule,
    RDSInstance,
    SecurityGroup,
)
from flawless.rules.aws.net_001 import NET001Rule


def test_known_bad_and_all_traffic() -> None:
    sg = SecurityGroup(
        id="sg-0123456789abcdef0",
        name="bad-rds-sg",
        ingress_rules=(
            IngressRule(
                protocol="-1",
                from_port=None,
                to_port=None,
                ipv4_cidrs=("0.0.0.0/0",),
            ),
            IngressRule(
                protocol="tcp", from_port=5432, to_port=5432, ipv6_cidrs=("::/0",)
            ),
            IngressRule(
                protocol="tcp",
                from_port=5400,
                to_port=5500,
                ipv4_cidrs=("0.0.0.0/0",),
            ),
        ),
    )
    rds = RDSInstance(
        identifier="prod-postgres-db",
        security_group_ids=(sg.id,),
    )
    snapshot = EnvironmentSnapshot(
        security_groups=(sg,),
        rds_instances=(rds,),
    )

    findings = NET001Rule().check(snapshot)

    assert len(findings) == 3
    for f in findings:
        assert f.rule_id == "NET-001"
        assert f.severity == Severity.CRITICAL
        assert f.evidence["attached_rds_instances"] == ["prod-postgres-db"]


def test_known_bad_ssh_and_rdp_are_high() -> None:
    sg = SecurityGroup(
        id="sg-ssh-rdp",
        name="ssh-rdp-sg",
        ingress_rules=(
            IngressRule(
                protocol="tcp",
                from_port=22,
                to_port=22,
                ipv4_cidrs=("0.0.0.0/0",),
            ),
            IngressRule(
                protocol="tcp",
                from_port=3389,
                to_port=3389,
                ipv6_cidrs=("::/0",),
            ),
        ),
    )
    snapshot = EnvironmentSnapshot(security_groups=(sg,))

    findings = NET001Rule().check(snapshot)

    assert len(findings) == 2
    for f in findings:
        assert f.rule_id == "NET-001"
        assert f.severity == Severity.HIGH


def test_known_good_private_cidr_and_https() -> None:
    sg = SecurityGroup(
        id="sg-good",
        name="good-sg",
        ingress_rules=(
            IngressRule(
                protocol="tcp",
                from_port=5432,
                to_port=5432,
                ipv4_cidrs=("10.0.0.0/16",),
            ),
            IngressRule(
                protocol="tcp",
                from_port=443,
                to_port=443,
                ipv4_cidrs=("0.0.0.0/0",),
            ),
            IngressRule(
                protocol="tcp",
                from_port=5432,
                to_port=5432,
                source_sg_ids=("sg-other",),
            ),
        ),
    )
    snapshot = EnvironmentSnapshot(security_groups=(sg,))

    assert NET001Rule().check(snapshot) == []


def test_unknown_partial_ports_skipped() -> None:
    sg = SecurityGroup(
        id="sg-partial",
        name="partial-ports-sg",
        ingress_rules=(
            IngressRule(
                protocol="tcp",
                from_port=5432,
                to_port=None,
                ipv4_cidrs=("0.0.0.0/0",),
            ),
        ),
    )
    snapshot = EnvironmentSnapshot(security_groups=(sg,))

    assert NET001Rule().check(snapshot) == []
