from fastapi.testclient import TestClient


def _register(client: TestClient, email: str, username: str, password: str = "Str0ng!Pass123"):
    return client.post(
        "/api/v1/auth/register",
        json={"email": email, "username": username, "password": password},
    )


def test_register_first_user_is_admin_and_second_is_analyst(test_client: TestClient) -> None:
    r1 = _register(test_client, "admin@cyberlab.example", "admin_one")
    assert r1.status_code == 201
    assert r1.json()["user"]["role"] == "admin"

    r2 = _register(test_client, "analyst@cyberlab.example", "analyst_one")
    assert r2.status_code == 201
    assert r2.json()["user"]["role"] == "analyst"

    dup = _register(test_client, "admin@cyberlab.example", "other_name")
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "EMAIL_EXISTS"


def test_password_policy_rejects_weak_passwords(test_client: TestClient) -> None:
    res = _register(test_client, "weak@cyberlab.example", "weak_user", password="password")
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "WEAK_PASSWORD"


def test_login_me_refresh_rotation_and_logout(test_client: TestClient) -> None:
    _register(test_client, "op@cyberlab.example", "operator")

    unauth = test_client.get("/api/v1/auth/me")
    assert unauth.status_code == 401

    bad_login = test_client.post(
        "/api/v1/auth/login",
        json={"email": "op@cyberlab.example", "password": "Wrong!Password99"},
    )
    assert bad_login.status_code == 401

    login = test_client.post(
        "/api/v1/auth/login",
        json={"email": "op@cyberlab.example", "password": "Str0ng!Pass123"},
    )
    assert login.status_code == 200
    tokens = login.json()["tokens"]

    me = test_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["username"] == "operator"

    refreshed = test_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200
    new_tokens = refreshed.json()["tokens"]
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    reuse = test_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert reuse.status_code == 401

    out = test_client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": new_tokens["refresh_token"]},
    )
    assert out.status_code == 200

    after_logout = test_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": new_tokens["refresh_token"]},
    )
    assert after_logout.status_code == 401


def test_auth_rate_limiting(test_client: TestClient) -> None:
    for _ in range(20):
        test_client.post(
            "/api/v1/auth/login",
            json={"email": "x@cyberlab.example", "password": "Wrong!Password1"},
        )
    limited = test_client.post(
        "/api/v1/auth/login",
        json={"email": "x@cyberlab.example", "password": "Wrong!Password1"},
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "RATE_LIMITED"
