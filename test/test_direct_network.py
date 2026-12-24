"""本机网络模式：不借用环境代理，故障冷却，执行与复核仍走原流程。"""
from __future__ import annotations

import uuid

import pytest
import requests

from app import checkin, db, exits
from app import config as cfg
from app.clock import local_now, to_local_iso
from app.crypto import encrypt_secret
from app.csu.cas import CasIpFrozenError
from app.csu.zhxg import ZhxgClient, new_session
from app.errors import AppError, LoginPausedError, RateLimitError


@pytest.fixture(autouse=True)
def direct_mode(monkeypatch):
    monkeypatch.setattr(cfg, "config", cfg.config.model_copy(update={
        "network_mode": "direct", "outbound_proxies": (),
    }))
    exits.reset()


@pytest.fixture()
def account():
    now = to_local_iso(local_now(cfg.config.tz))
    user = db.upsert_user("local-network-test@example.com", now)
    row = db.insert_account({
        "user_id": user["id"], "csu_username": uuid.uuid4().hex,
        "password_enc": encrypt_secret("test-password"), "enabled": 1,
        "created_at": now, "updated_at": now,
    })
    yield row
    db.delete_account(user["id"], row["id"])


def test_direct_request_does_not_use_configured_or_environment_proxies(monkeypatch):
    monkeypatch.setattr(cfg.config, "outbound_proxies", ("http://configured-proxy:1234",))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://environment-proxy:1234")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "untrusted-ca.pem")
    sent = []

    def capture(_adapter, request, **kwargs):
        sent.append(kwargs)
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response._content = b"ok"
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", capture)
    session = new_session()
    assert session.get("https://ca.csu.edu.cn/", timeout=1).status_code == 200
    assert len(sent) == 1
    assert not sent[0]["proxies"]
    assert sent[0]["verify"] is True
    assert session.csu_exit == exits.DIRECT
    assert exits.summary() == {"healthy": 1, "total": 1}


@pytest.mark.parametrize("failure", ["frozen", "unreachable"])
def test_direct_exit_waits_for_cooldown_before_a_new_session(monkeypatch, failure):
    now = [1000.0]
    monkeypatch.setattr(exits.time, "time", lambda: now[0])
    if failure == "frozen":
        assert exits.mark_frozen(exits.DIRECT, "test freeze") is None
    else:
        exits.mark_unreachable(exits.DIRECT)

    assert not exits.available()
    assert exits.summary() == {"healthy": 0, "total": 1}
    with pytest.raises(RateLimitError, match="冷却"):
        new_session()

    now[0] += cfg.config.ip_freeze_cooldown_seconds + 1
    assert exits.available()
    assert new_session().csu_exit == exits.DIRECT


def test_direct_mode_runs_checkin_without_a_proxy(account, monkeypatch):
    calls = []

    def no_task(row):
        calls.append(row["id"])
        return None, {"code": checkin.NO_TASK_CODE}, checkin.NO_TASK_CODE, "PA"

    monkeypatch.setattr(checkin, "_business_status", no_task)
    result = checkin.run_checkin(account, "manual")

    assert result["status"] == "no_task"
    assert calls == [account["id"]]
    assert db.list_records(account["id"])[0]["status"] == "no_task"


def test_direct_cooldown_defers_scheduled_checkin_without_requesting_school(account, monkeypatch):
    exits.mark_unreachable(exits.DIRECT)
    monkeypatch.setattr(requests.Session, "request", lambda *_a, **_kw: pytest.fail("冷却中不应请求学校"))

    result = checkin.run_checkin(account, "schedule")

    assert result["status"] == "waiting"
    assert result["deferred"] is True
    assert db.list_records(account["id"]) == []


def test_direct_freeze_pauses_login_without_failover(real_login, monkeypatch):
    client = ZhxgClient()
    calls = []

    def frozen(*_args, **_kwargs):
        calls.append(True)
        raise CasIpFrozenError("您的IP已被冻结")

    monkeypatch.setattr(client, "login", frozen)
    with pytest.raises(CasIpFrozenError):
        checkin.cas_login(client, "test-student", "test-password", entry=checkin.ENTRY_CHECKIN)
    with pytest.raises(LoginPausedError):
        checkin.cas_login(client, "test-student", "test-password", entry=checkin.ENTRY_CHECKIN)

    assert calls == [True]
    assert exits.summary() == {"healthy": 0, "total": 1}


def test_proxy_mode_without_configured_proxy_does_not_fall_back_to_direct(monkeypatch):
    monkeypatch.setattr(cfg.config, "network_mode", "proxy")
    monkeypatch.setenv("HTTPS_PROXY", "http://environment-proxy:1234")
    with pytest.raises(AppError, match="未配置校园网代理"):
        new_session()
    assert exits.summary() == {"healthy": 0, "total": 0}
