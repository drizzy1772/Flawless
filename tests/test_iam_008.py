from datetime import datetime, timedelta, timezone

from flawless.models.finding import Severity
from flawless.models.snapshot import AccessKey, EnvironmentSnapshot, IAMUser
from flawless.rules.aws.iam_008 import IAM008Rule


def test_known_bad_stale_active_key() -> None:
    collected_at = datetime(2026, 6, 1, tzinfo=timezone.utc)
    key = AccessKey(
        id="AKIA1", status="Active", created_at=collected_at - timedelta(days=100)
    )
    user = IAMUser(
        name="alice", arn="arn:aws:iam::123456789012:user/alice", access_keys=(key,)
    )

    snapshot = EnvironmentSnapshot(collected_at=collected_at, users=(user,))
    findings = IAM008Rule().check(snapshot)

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-008"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].resource.id == "alice"
    assert findings[0].discriminator == "AKIA1"
    assert findings[0].evidence["access_key_id"] == "AKIA1"
    assert findings[0].evidence["age_days"] == 100


def test_known_good_fresh_or_inactive_key() -> None:

    collected_at = datetime(2026, 6, 1, tzinfo=timezone.utc)

    k1 = AccessKey(
        id="k1",
        status="Active",
        created_at=collected_at - timedelta(days=90),
    )

    k2 = AccessKey(
        id="k2",
        status="Inactive",
        created_at=collected_at - timedelta(days=200),
    )

    user = IAMUser(name="alice", access_keys=(k1, k2))
    snapshot = EnvironmentSnapshot(collected_at=collected_at, users=(user,))

    findings = IAM008Rule().check(snapshot)

    assert findings == []


def test_unknown_dates_skipped() -> None:

    collected_at = datetime(2026, 6, 1, tzinfo=timezone.utc)

    stale_keys = AccessKey(
        id="stale-key",
        status="Active",
        created_at=collected_at - timedelta(days=100),
    )

    users_a = IAMUser(name="alice", access_keys=(stale_keys,))
    snapshot_no_collected = EnvironmentSnapshot(collected_at=None, users=(users_a,))

    findings = IAM008Rule().check(snapshot_no_collected)

    assert findings == []

    unknown_key = AccessKey(
        id="unknown-key",
        status="Active",
        created_at=None,
    )

    user_b = IAMUser(name="bob", access_keys=(unknown_key,))

    snapshot_no_created = EnvironmentSnapshot(
        collected_at=collected_at, users=(user_b,)
    )

    assert IAM008Rule().check(snapshot_no_created) == []


def test_custom_max_age_days_config() -> None:
    collected_at = datetime(2026, 6, 1, tzinfo=timezone.utc)

    key = AccessKey(
        id="key",
        status="Active",
        created_at=collected_at - timedelta(days=45),
    )
    user = IAMUser(name="alice", access_keys=(key,))
    snapshot = EnvironmentSnapshot(collected_at=collected_at, users=(user,))

    findings = IAM008Rule(config={"max_age_days": 30}).check(snapshot)

    assert len(findings) == 1
    assert findings[0].evidence["max_age_days"] == 30
