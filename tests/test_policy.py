import json
from urllib.parse import quote

import pytest

from flawless.models.policy import PolicyDocument, PolicyParseError, Statement


def test_action_string_becomes_tuple() -> None:
    stmt = Statement.from_dict({"Effect": "Allow", "Action": "s3:GetObject"})
    assert stmt.actions == ("s3:GetObject",)


def test_missing_action_is_empty() -> None:
    stmt = Statement.from_dict({"Effect": "Allow"})
    assert stmt.actions == ()


def test_single_statement_dict_is_wrapped() -> None:
    doc = PolicyDocument.from_dict(
        {
            "Statement": {"Effect": "Allow", "Action": "s3:GetObject"},
        }
    )

    assert len(doc.statements) == 1
    assert doc.statements[0].actions == ("s3:GetObject",)


def test_principal_star_normalized() -> None:
    stmt = Statement.from_dict({"Effect": "Allow", "Principal": "*"})

    assert stmt.principals == {"AWS": ("*",)}


def test_principal_service_preserved() -> None:
    stmt = Statement.from_dict(
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}}
    )

    assert stmt.principals == {"Service": ("ec2.amazonaws.com",)}


def test_effect_case_insensitive() -> None:
    stmt = Statement.from_dict({"Effect": "allow"})

    assert stmt.is_allow is True


def test_condition_keys_lowercased_across_operators() -> None:
    stmt = Statement.from_dict(
        {
            "Effect": "Allow",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": "123456789012"},
                "ForAnyValue:StringLike": {"s3:ExistingObjectTag/Env": "prod"},
            },
        }
    )
    assert stmt.condition_keys() == {"aws:sourceaccount", "s3:existingobjecttag/env"}


def test_condition_with_bad_operand_does_not_crash() -> None:
    stmt = Statement.from_dict(
        {"Effect": "Allow", "Condition": {"StringEquals": "not-a-dict"}}
    )
    assert stmt.conditions == {}
    assert stmt.condition_keys() == set()


def test_document_from_json_string() -> None:
    payload = {
        "Version": "2012-10-17",
        "Statement": {"Effect": "Allow", "Action": "s3:GetObject"},
    }

    expected = PolicyDocument.from_dict(payload)
    assert PolicyDocument.from_raw(json.dumps(payload)) == expected
    assert PolicyDocument.from_raw(quote(json.dumps(payload))) == expected


def test_roundtrip_normalized_form() -> None:
    raw = {
        "Version": "2012-10-17",
        "Id": "policy-1",
        "Statement": {
            "Sid": "AllowRead",
            "Effect": "allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::my-bucket/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}},
        },
    }

    doc = PolicyDocument.from_dict(raw)
    assert PolicyDocument.from_dict(doc.to_dict()) == doc


def test_missing_effect_raises_policy_parse_error() -> None:
    with pytest.raises(PolicyParseError):
        Statement.from_dict({"Action": "s3:GetObject"})
    with pytest.raises(PolicyParseError):
        Statement.from_dict({"Effect": "Maybe"})
