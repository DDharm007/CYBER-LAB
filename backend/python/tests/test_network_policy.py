import pytest
from app.engines.target_policy import TargetPolicyError, parse_ports, validate_scan_target
from fastapi.testclient import TestClient

ALLOWLIST = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def test_validate_private_ip_and_cidr() -> None:
    res = validate_scan_target(
        "127.0.0.1",
        authorization_confirmed=True,
        allowed_cidrs=ALLOWLIST,
    )
    assert res.expanded_host_count == 1
    assert res.target_type == "ip"

    cidr = validate_scan_target(
        "192.168.1.0/24",
        authorization_confirmed=True,
        allowed_cidrs=ALLOWLIST,
    )
    assert cidr.expanded_host_count == 256
    assert cidr.target_type == "cidr"


def test_validate_rejects_unauthorized_public_metadata_and_large_cidr() -> None:
    with pytest.raises(TargetPolicyError) as err1:
        validate_scan_target("127.0.0.1", authorization_confirmed=False, allowed_cidrs=ALLOWLIST)
    assert err1.value.code == "AUTHORIZATION_REQUIRED"

    with pytest.raises(TargetPolicyError) as err2:
        validate_scan_target("8.8.8.8", authorization_confirmed=True, allowed_cidrs=ALLOWLIST)
    assert err2.value.code == "OUTSIDE_ALLOWLIST"

    with pytest.raises(TargetPolicyError) as err3:
        validate_scan_target(
            "169.254.169.254",
            authorization_confirmed=True,
            allowed_cidrs=["0.0.0.0/0"],
        )
    assert err3.value.code == "BLOCKED_METADATA_ENDPOINT"

    with pytest.raises(TargetPolicyError) as err4:
        validate_scan_target("10.0.0.0/16", authorization_confirmed=True, allowed_cidrs=ALLOWLIST)
    assert err4.value.code == "RANGE_TOO_LARGE"


def test_parse_ports() -> None:
    assert parse_ports("443, 22, 80-82") == [22, 80, 81, 82, 443]
    with pytest.raises(TargetPolicyError):
        parse_ports("0")
    with pytest.raises(TargetPolicyError):
        parse_ports("1-2000")


def test_validate_endpoint_enforces_auth_and_policy(test_client: TestClient) -> None:
    reg = test_client.post(
        "/api/v1/auth/register",
        json={
            "email": "net@cyberlab.example",
            "username": "net_ops",
            "password": "Str0ng!Pass123",
        },
    )
    hdr = {"Authorization": f"Bearer {reg.json()['tokens']['access_token']}"}

    ok = test_client.post(
        "/api/v1/tools/network-scanner/validate",
        json={"target": "127.0.0.1", "authorization_confirmed": True},
        headers=hdr,
    )
    assert ok.status_code == 200
    assert ok.json()["allowed"] is True

    denied = test_client.post(
        "/api/v1/tools/network-scanner/validate",
        json={"target": "8.8.8.8", "authorization_confirmed": True},
        headers=hdr,
    )
    assert denied.status_code == 400
    assert denied.json()["error"]["code"] == "OUTSIDE_ALLOWLIST"
