from fastapi.testclient import TestClient

import app.database as database
from app.main import app


def test_register_login_and_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        tmp_path / "test_users.db",
    )

    with TestClient(app) as client:
        register_response = client.post(
            "/api/auth/register",
            json={
                "username": "nithin",
                "password": "password123",
            },
        )
        assert register_response.status_code == 201
        assert register_response.json()["username"] == "nithin"

        login_response = client.post(
            "/api/auth/login",
            json={
                "username": "nithin",
                "password": "password123",
            },
        )
        assert login_response.status_code == 200
        token = login_response.json()["access_token"]

        profile_response = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert profile_response.status_code == 200
        assert profile_response.json()["username"] == "nithin"
