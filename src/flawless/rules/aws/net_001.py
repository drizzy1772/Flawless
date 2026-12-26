from __future__ import annotations

from typing import ClassVar

from flawless.models.common import ResourceRef, ResourceType
from flawless.models.finding import Auditor, Category, Finding, Severity
from flawless.models.snapshot import EnvironmentSnapshot
from flawless.rules.base import Rule, RuleMeta, register_rule

WORLD_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})
DB_PORTS: frozenset[int] = frozenset({5432, 3306, 1433, 1521, 6379, 27017})
ADMIN_PORTS: frozenset[int] = frozenset({22, 3389})


@register_rule
class NET001Rule(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="NET-001",
        title="Security group open to the world on a sensitive port",
        default_severity=Severity.CRITICAL,
        category=Category.NETWORK,
        auditor=Auditor.IAM,
        description=(
            "Security group allows inbound traffic from 0.0.0.0/0 or ::/0 "
            "on a sensitive port or all ports."
        ),
        remediation=(
            "Restrict ingress CIDR ranges to specific trusted IP addresses "
            "or VPCs, or reference a source security group."
        ),
        references=(
            "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
        ),
        tags=("network", "security-group", "exposure"),
    )

    def check(self, snapshot: EnvironmentSnapshot) -> list[Finding]:
        findings: list[Finding] = []

        attached_rds: dict[str, list[str]] = {}
        for rds in snapshot.rds_instances:
            for sg_id in rds.security_group_ids:
                if sg_id not in attached_rds:
                    attached_rds[sg_id] = []
                attached_rds[sg_id].append(rds.identifier)

        for sg in snapshot.security_groups:
            resource = ResourceRef(ResourceType.SECURITY_GROUP, sg.id)
            rds_ids = sorted(attached_rds.get(sg.id, []))

            for idx, rule in enumerate(sg.ingress_rules):
                world_cidrs = [
                    cidr
                    for cidr in rule.ipv4_cidrs + rule.ipv6_cidrs
                    if cidr in WORLD_CIDRS
                ]
                if not world_cidrs:
                    continue

                is_all_traffic = rule.protocol == "-1" or (
                    rule.from_port is None and rule.to_port is None
                )
                if is_all_traffic:
                    severity = Severity.CRITICAL
                    matched_ports: list[int] = []
                    port_desc = "all traffic"
                elif rule.from_port is not None and rule.to_port is not None:
                    matched_db = sorted(
                        p for p in DB_PORTS if rule.from_port <= p <= rule.to_port
                    )
                    matched_admin = sorted(
                        p for p in ADMIN_PORTS if rule.from_port <= p <= rule.to_port
                    )
                    if matched_db:
                        severity = Severity.CRITICAL
                        matched_ports = sorted(set(matched_db + matched_admin))
                    elif matched_admin:
                        severity = Severity.HIGH
                        matched_ports = matched_admin
                    else:
                        continue
                    port_desc = f"port(s) {', '.join(str(p) for p in matched_ports)}"
                else:
                    continue

                sorted_world_cidrs = sorted(world_cidrs)
                findings.append(
                    Finding(
                        rule_id=self.meta.id,
                        title=self.meta.title,
                        severity=severity,
                        category=self.meta.category,
                        auditor=self.meta.auditor,
                        resource=resource,
                        source=snapshot.source,
                        description=(
                            f"Security group '{sg.id}' allows inbound {port_desc} "
                            f"from {', '.join(sorted_world_cidrs)}."
                        ),
                        remediation=self.meta.remediation,
                        references=self.meta.references,
                        tags=self.meta.tags,
                        evidence={
                            "protocol": rule.protocol,
                            "from_port": rule.from_port,
                            "to_port": rule.to_port,
                            "world_cidrs": sorted_world_cidrs,
                            "matched_ports": matched_ports,
                            "attached_rds_instances": rds_ids,
                        },
                        discriminator=f"{idx}:{rule.protocol}:{rule.from_port}:{rule.to_port}",
                    )
                )

        return findings
