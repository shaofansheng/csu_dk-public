"""共享服务器不向任何 HTTP 客户端返回管理验证码。"""
from __future__ import annotations

import uuid

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from app import auth
from app import config as cfg
from app.main import app

CODE = "526871"


@pytest.fixture(autouse=True)
def isolated_server_login(monkeypatch):
    monkeypatch.setattr(cfg.config, "dev_code_in_browser", False)
    monkeypatch.setattr(cfg.config, "allowed_emails", ())
    for limiter in auth.limiters.values():
        limiter.reset()

    def no_network(*_args, **_kwargs):
        raise AssertionError("登录测试不能请求真实学校或邮件服务")

    monkeypatch.setattr("requests.sessions.Session.request", no_network)


@pytest.fixture()
def client():
    return TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))


@pytest.mark.parametrize("endpoint", ["/ui/code", "/api/auth/request-code"])
@pytest.mark.parametrize("headers", [
    {},
    {"x-forwarded-for": "127.0.0.1"},
    {"x-real-ip": "127.0.0.1"},
    {"host": "localhost", "x-forwarded-for": "203.0.113.42"},
])
def test_shared_server_never_echoes_code(client, monkeypatch, endpoint, headers):
    monkeypatch.setattr(auth, "request_login_code", lambda *_args: {"sent": False, "dev_code": CODE})
    payload = {"email": "local@example.com"}
    kwargs = {"data" if endpoint.startswith("/ui/") else "json": payload}
    response = client.post(endpoint, headers=headers, **kwargs)
    assert response.status_code == 200
    assert CODE not in response.text
    assert "SSH" in response.text
    assert response.headers["cache-control"] == "no-store"
    if endpoint.startswith("/ui/"):
        field = BeautifulSoup(response.text, "html.parser").select_one('input[name="code"]')
        assert field.get("value", "") == ""
        assert not field.has_attr("disabled")
    else:
        assert "devCode" not in response.json()


@pytest.mark.parametrize("endpoint", ["/ui/code", "/api/auth/request-code"])
def test_personal_local_mode_can_still_echo_code(client, monkeypatch, endpoint):
    monkeypatch.setattr(cfg.config, "dev_code_in_browser", True)
    monkeypatch.setattr(auth, "request_login_code", lambda *_args: {"sent": False, "dev_code": CODE})
    kwargs = {"data" if endpoint.startswith("/ui/") else "json": {"email": "local@example.com"}}
    response = client.post(endpoint, **kwargs)
    assert response.status_code == 200
    assert CODE in response.text


@pytest.mark.parametrize("endpoint", ["/ui/code", "/api/auth/request-code"])
def test_server_code_from_private_channel_can_log_in(client, monkeypatch, endpoint):
    delivered = {}

    def private_delivery(email, code):
        delivered[email] = code
        return {"sent": False, "dev_code": code}

    monkeypatch.setattr(auth, "send_login_code", private_delivery)
    email = f"server-{uuid.uuid4().hex}@example.com"
    kwargs = {"data" if endpoint.startswith("/ui/") else "json": {"email": email}}
    response = client.post(endpoint, **kwargs)
    assert response.status_code == 200
    code = delivered[email]
    assert code not in response.text
    if endpoint.startswith("/ui/"):
        login = client.post("/ui/login", data={"email": email, "code": code})
        assert login.status_code == 204
    else:
        login = client.post("/api/auth/verify", json={"email": email, "code": code})
        assert login.status_code == 200
    assert client.get("/api/auth/me").json()["user"]["email"] == email


def test_login_page_explains_server_login_without_promising_browser_code(client, monkeypatch):
    html = client.get("/").text
    assert "服务器个人版" in html
    assert "SSH" in html
    assert "本机页面会显示验证码" not in html
    monkeypatch.setattr(cfg.config, "dev_code_in_browser", True)
    html = client.get("/").text
    assert "本地个人版" in html
    assert "本机页面会显示验证码" in html


def test_server_code_visibility_can_be_disabled_by_environment(monkeypatch):
    monkeypatch.setenv("CSU_DK_DEV_CODE_IN_BROWSER", "false")
    assert cfg.Settings(_env_file=None).dev_code_in_browser is False
    monkeypatch.delenv("CSU_DK_DEV_CODE_IN_BROWSER")
    assert cfg.Settings(_env_file=None).dev_code_in_browser is True
