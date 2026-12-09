from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def get_token(username, password):
    response = client.post(
        "/token",
        data={"username": username, "password": password}
    )
    return response.json()["access_token"]


def test_admin_login():
    response = client.post(
        "/token",
        data={"username": "admin", "password": "admin123"}
    )
    assert response.status_code == 200


def test_protected_endpoint_without_token():
    response = client.get("/api/users")
    assert response.status_code == 401


def test_admin_access():
    token = get_token("admin", "admin123")
    response = client.get(
        "/api/admin",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200


def test_user_denied_admin_access():
    token = get_token("user", "user123")
    response = client.get(
        "/api/admin",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 403


def test_valid_order():
    token = get_token("admin", "admin123")
    response = client.post(
        "/api/orders",
        headers={"Authorization": f"Bearer {token}"},
        json={"product": "Laptop", "quantity": 2, "price": 55000}
    )
    assert response.status_code == 200


def test_invalid_order():
    token = get_token("admin", "admin123")
    response = client.post(
        "/api/orders",
        headers={"Authorization": f"Bearer {token}"},
        json={"product": "A", "quantity": -5, "price": 55000}
    )
    assert response.status_code == 422