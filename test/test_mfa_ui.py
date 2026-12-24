"""本人短信认证界面的交互测试；不请求学校或发送短信。"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from app import auth, db, mfa
from app import config as cfg
from app.clock import local_now, to_local_iso
from app.crypto import encrypt_secret
from app.errors import AppError, BadRequestError, ForbiddenError
from app.main import app


@pytest.fixture()
def setup_ui(monkeypatch):
    def no_network(*_args, **_kwargs):
        raise AssertionError("短信界面测试不允许真实网络请求")

    monkeypatch.setattr("requests.Session.request", no_network)
    now = to_local_iso(local_now(cfg.config.tz))
    user = db.upsert_user(f"mfa-ui-{uuid4().hex}@example.com", now)
    client = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    client.cookies.set(auth.SESSION_COOKIE, auth.create_session(user["id"]))
    pending = {
        user["id"]: {
            "challenge_id": "opaque-ui-challenge",
            "username_tail": "6789",
            "sent": False,
            "expires_in": 480,
            "retry_after": 0,
        },
    }
    status = Mock(side_effect=lambda uid: pending.get(uid))
    send = Mock()
    complete = Mock()

    def cancel_pending(uid, challenge_id=None):
        challenge = pending.get(uid)
        if challenge_id is not None and (not challenge or challenge["challenge_id"] != challenge_id):
            raise ForbiddenError("认证请求不存在或已过期，请重新添加账号。")
        pending.pop(uid, None)

    cancel = Mock(side_effect=cancel_pending)
    monkeypatch.setattr(mfa, "status", status)
    monkeypatch.setattr(mfa, "send_code", send)
    monkeypatch.setattr(mfa, "complete", complete)
    monkeypatch.setattr(mfa, "cancel", cancel)
    return SimpleNamespace(client=client, user=user, pending=pending, status=status,
                           send=send, complete=complete, cancel=cancel, now=now)


@pytest.mark.parametrize("path", ["send", "complete", "cancel"])
def test_mfa_endpoints_require_management_session(setup_ui, path):
    setup_ui.client.cookies.clear()
    response = setup_ui.client.post(f"/ui/mfa/{path}",
                                    data={"challengeId": "opaque-ui-challenge", "code": "123456"},
                                    headers={"HX-Request": "true"})
    assert response.status_code == 204
    assert response.headers["HX-Redirect"] == "/"
    assert "opaque-ui-challenge" not in response.text
    setup_ui.status.assert_not_called()
    setup_ui.send.assert_not_called()
    setup_ui.complete.assert_not_called()
    setup_ui.cancel.assert_not_called()


def test_account_creation_requiring_mfa_does_not_save_or_send(setup_ui, monkeypatch):
    def needs_mfa(*_args, **_kwargs):
        raise mfa.MfaPendingError()

    monkeypatch.setattr("app.ui.accounts_service.create_or_update", needs_mfa)
    response = setup_ui.client.post("/ui/accounts", data={
        "csuUsername": "2023123456789", "password": "School-password-not-for-html",
    })
    assert response.status_code == 200
    assert "学校短信认证" in response.text
    assert "6789" in response.text
    assert "School-password-not-for-html" not in response.text
    assert "2023123456789" not in response.text
    assert db.list_accounts(setup_ui.user["id"]) == []
    setup_ui.send.assert_not_called()
    setup_ui.complete.assert_not_called()


@pytest.mark.parametrize("path", ["/dashboard", "/ui/form"])
def test_refresh_restores_challenge_without_sending_sms(setup_ui, path):
    response = setup_ui.client.get(path)
    assert response.status_code == 200
    soup = BeautifulSoup(response.text, "html.parser")
    card = soup.select_one("#form-card")
    assert card is not None
    assert "学校短信认证" in card.get_text()
    assert {form["hx-post"] for form in card.select("form")} == {
        "/ui/mfa/send", "/ui/mfa/complete", "/ui/mfa/cancel",
    }
    for form in card.select("form"):
        assert form.select_one('input[name="challengeId"]')["value"] == "opaque-ui-challenge"
        assert "hx-trigger" not in form.attrs
        assert not form.select('input[name="password"], input[name="csuUsername"]')
        if form["hx-post"] != "/ui/mfa/complete":
            assert not form.select('input[name="code"]')
    code = card.select_one('input[name="code"]')
    assert code["pattern"] == "[0-9]{4,8}"
    assert code["maxlength"] == "8"
    assert not code.get("value")
    setup_ui.send.assert_not_called()
    setup_ui.complete.assert_not_called()


def test_sms_is_only_requested_on_send_button_post(setup_ui):
    def mark_sent(uid, challenge_id):
        assert challenge_id == setup_ui.pending[uid]["challenge_id"]
        setup_ui.pending[uid].update(sent=True, retry_after=60)

    setup_ui.send.side_effect = mark_sent
    response = setup_ui.client.post("/ui/mfa/send", data={"challengeId": "opaque-ui-challenge"})
    setup_ui.send.assert_called_once_with(setup_ui.user["id"], "opaque-ui-challenge")
    setup_ui.complete.assert_not_called()
    assert "已向学校请求发送短信" in response.text
    assert "重新获取学校短信验证码" in response.text
    assert "60 秒" in response.text


def test_sms_send_error_keeps_challenge_and_cancel_action(setup_ui):
    setup_ui.send.side_effect = BadRequestError("学校短信请求暂未完成，请稍后重试。")
    response = setup_ui.client.post("/ui/mfa/send", data={"challengeId": "opaque-ui-challenge"})
    assert "学校短信请求暂未完成" in response.text
    assert 'hx-post="/ui/mfa/cancel"' in response.text
    assert "opaque-ui-challenge" in response.text
    assert db.list_accounts(setup_ui.user["id"]) == []


def test_mfa_success_saves_and_refreshes_account_list(setup_ui):
    def finish(uid, challenge_id, code):
        assert challenge_id == setup_ui.pending[uid]["challenge_id"]
        assert code == "854219"
        account = db.insert_account({
            "user_id": uid, "csu_username": "2023123456789", "password_enc": encrypt_secret("secret"),
            "enabled": 1, "dkdz": "升华8栋", "created_at": setup_ui.now, "updated_at": setup_ui.now,
        })
        setup_ui.pending.pop(uid)
        return {"account_id": account["id"], "verify": {"ok": True}}

    setup_ui.complete.side_effect = finish
    response = setup_ui.client.post("/ui/mfa/complete", data={
        "challengeId": "opaque-ui-challenge", "code": "854219",
    })
    setup_ui.complete.assert_called_once_with(setup_ui.user["id"], "opaque-ui-challenge", "854219")
    assert "验证通过，已保存" in response.text
    assert "添加打卡账号" in response.text
    assert "2023123456789" in response.text
    assert 'id="accounts-card" hx-swap-oob="true"' in response.text
    assert "854219" not in response.text
    assert "opaque-ui-challenge" not in response.text
    setup_ui.send.assert_not_called()


def test_mfa_rejection_never_refills_code(setup_ui):
    setup_ui.complete.side_effect = BadRequestError("短信验证码未通过，请核对后重试。")
    response = setup_ui.client.post("/ui/mfa/complete", data={
        "challengeId": "opaque-ui-challenge", "code": "854219",
    })
    assert "短信验证码未通过" in response.text
    assert "opaque-ui-challenge" in response.text
    assert "854219" not in response.text
    assert not BeautifulSoup(response.text, "html.parser").select_one('input[name="code"]').get("value")
    assert db.list_accounts(setup_ui.user["id"]) == []


def test_expired_challenge_returns_account_form_with_message(setup_ui):
    setup_ui.pending.clear()
    setup_ui.complete.side_effect = BadRequestError("认证请求不存在或已过期，请重新添加账号。")
    response = setup_ui.client.post("/ui/mfa/complete", data={
        "challengeId": "opaque-ui-challenge", "code": "854219",
    })
    assert "已过期" in response.text
    assert "添加打卡账号" in response.text
    assert "opaque-ui-challenge" not in response.text
    assert "854219" not in response.text


@pytest.mark.parametrize("path", ["send", "complete", "cancel"])
def test_forged_challenge_uses_current_user_and_does_not_reveal_other_pending(setup_ui, path):
    setup_ui.pending.clear()
    other_user_id = setup_ui.user["id"] + 10000
    setup_ui.pending[other_user_id] = {
        "challenge_id": "other-users-challenge", "username_tail": "9876", "sent": True,
        "expires_in": 400, "retry_after": 60,
    }
    operation = getattr(setup_ui, path)
    operation.side_effect = ForbiddenError("认证请求不存在或已过期，请重新添加账号。")
    response = setup_ui.client.post(f"/ui/mfa/{path}", data={
        "challengeId": "other-users-challenge", "code": "854219", "user_id": other_user_id,
    })
    assert operation.call_args.args[:2] == (setup_ui.user["id"], "other-users-challenge")
    assert "认证请求不存在或已过期" in response.text
    assert "other-users-challenge" not in response.text
    assert "9876" not in response.text
    assert "854219" not in response.text
    assert other_user_id in setup_ui.pending


def test_cancel_restores_blank_account_form(setup_ui):
    response = setup_ui.client.post("/ui/mfa/cancel", data={"challengeId": "opaque-ui-challenge"})
    setup_ui.cancel.assert_called_once_with(setup_ui.user["id"], "opaque-ui-challenge")
    assert "已取消认证" in response.text
    assert "添加打卡账号" in response.text
    assert "opaque-ui-challenge" not in response.text
    assert setup_ui.user["id"] not in setup_ui.pending
    setup_ui.send.assert_not_called()


def test_logout_cancels_pending_and_destroys_session(setup_ui):
    token = setup_ui.client.cookies.get(auth.SESSION_COOKIE)
    response = setup_ui.client.post("/ui/logout")
    setup_ui.cancel.assert_called_once_with(setup_ui.user["id"])
    assert response.status_code == 204
    assert response.headers["HX-Redirect"] == "/"
    assert auth.resolve_session(token) is None
    assert setup_ui.user["id"] not in setup_ui.pending


def test_internal_mfa_error_is_not_exposed(setup_ui):
    setup_ui.send.side_effect = AppError("private-cas-html-and-token")
    response = setup_ui.client.post("/ui/mfa/send", data={"challengeId": "opaque-ui-challenge"})
    assert "private-cas-html-and-token" not in response.text
    assert "服务端内部错误" in response.text
