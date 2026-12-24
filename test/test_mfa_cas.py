"""学校短信二次认证协议：只使用假响应，禁止真实登录或发送短信。"""
from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from app.csu import cas
from app.csu.zhxg import API_SYS, CAS_CALLBACK, ZhxgClient
from app.errors import BadRequestError, SecretDecryptError, UpstreamError

PARAMS = {"service": CAS_CALLBACK, "reAuthType": "3", "isMultifactor": "true",
          "reAuthUserId": "private-user", "isSleepAccount": "0"}
PASSWORD_PAGE = ('<form id="pwdFromId"><input id="execution" value="execution">'
                 '<input id="pwdEncryptSalt" value="0123456789abcdef"></form>')


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("MFA 单测不允许真实网络请求")

    monkeypatch.setattr(requests.Session, "request", forbidden)


def page(**updates):
    return "<script>var reAuthParams = " + json.dumps(PARAMS | updates) + ";</script>"


def challenge():
    result = cas._parse_mfa_challenge(page(), CAS_CALLBACK)
    assert result is not None
    return result


def session_with(payload, status=200):
    session = Mock(spec=requests.Session)
    session.post.return_value = SimpleNamespace(status_code=status, json=lambda: payload)
    return session


@pytest.mark.parametrize("stage", ["initial", "password", "captcha"])
def test_real_redirect_keeps_challenge_in_same_session_without_sending_sms(stage, monkeypatch):
    session = Mock(spec=requests.Session)
    mfa_page = SimpleNamespace(url=cas.MFA_URL + "?ticket=private-ticket", text=page())
    login_page = SimpleNamespace(url=cas.CAS_BASE + "/login", text=PASSWORD_PAGE)
    session.get.side_effect = [mfa_page] if stage == "initial" else [login_page, mfa_page]
    session.post.return_value = mfa_page
    monkeypatch.setattr(cas, "_needs_captcha", lambda *_args: stage == "captcha")
    events = []
    monkeypatch.setattr(cas, "log_event", lambda *args, **kwargs: events.append((args, kwargs)))
    with pytest.raises(cas.CasMfaRequired) as caught:
        cas.cas_login(session, "private-username", "private-password", CAS_CALLBACK)
    assert caught.value.challenge == challenge()
    assert session.post.call_count == (1 if stage == "password" else 0)
    assert "private-" not in str(caught.value) + repr(events) + repr(caught.value.challenge)


@pytest.mark.parametrize("updates", [
    {"service": "https://attacker.invalid/callback"},
    {"service": CAS_CALLBACK + "?unexpected=1"},
    {"service": None}, {"reAuthType": "2"}, {"reAuthType": ["3"]},
    {"isMultifactor": "false"}, {"isMultifactor": None}, {"isMultifactor": [True]},
    {"reAuthUserId": None}, {"reAuthUserId": []}, {"reAuthUserId": ""},
    {"reAuthUserId": " user "}, {"reAuthUserId": "user\r\ninjected"}, {"reAuthUserId": "u" * 257},
    {"isSleepAccount": True}, {"isSleepAccount": "unexpected"},
])
def test_invalid_challenge_is_mfa_without_usable_parameters(updates):
    with pytest.raises(cas.CasMfaRequired) as caught:
        cas._check_mfa_url(cas.MFA_URL, page(**updates), CAS_CALLBACK)
    assert caught.value.challenge is None
    assert "private-" not in str(caught.value)


@pytest.mark.parametrize("html", [
    "<div>private-page 短信验证码</div>", "reAuthParams=invalid-private-json",
    "reAuthParams=[]", "reAuthParams=null", "reAuthParams={}",
    'reAuthParams={"service":"one","service":"two"}',
    "reAuthParams=" + "[" * 2000,
    page() + page(),
])
def test_unknown_page_structure_never_becomes_password_error(html):
    with pytest.raises(cas.CasMfaRequired) as caught:
        cas._check_mfa_url(cas.MFA_URL, html, CAS_CALLBACK)
    assert caught.value.challenge is None
    assert cas.classify_error(str(caught.value)) == "mfa"
    assert "private-" not in str(caught.value)


@pytest.mark.parametrize("url", [
    "http://ca.csu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do",
    "https://ca.csu.edu.cn.attacker.invalid/authserver/reAuthCheck/reAuthLoginView.do",
    "https://ca.csu.edu.cn:444/authserver/reAuthCheck/reAuthLoginView.do",
    "https://private-user@ca.csu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do",
    "https://ca.csu.edu.cn:invalid/authserver/reAuthCheck/reAuthLoginView.do",
    cas.CAS_BASE + "/login",
])
def test_only_official_https_mfa_url_is_recognized(url):
    assert cas._check_mfa_url(url, page(), CAS_CALLBACK) is None


@pytest.mark.parametrize("factor", [True, 1, "1", "true"])
def test_supported_server_scalar_forms_are_normalized(factor):
    actual = cas._parse_mfa_challenge(page(reAuthType=3, isMultifactor=factor), CAS_CALLBACK)
    assert actual is not None
    assert actual.reauth_type == "3"
    assert actual.is_multifactor == str(factor).lower()


def test_challenge_callback_is_bound_to_actual_login_service(monkeypatch):
    session = Mock(spec=requests.Session)
    session.get.return_value = SimpleNamespace(url=cas.CAS_BASE + "/login", text=PASSWORD_PAGE)
    session.post.return_value = SimpleNamespace(url=cas.MFA_URL, text=page())
    monkeypatch.setattr(cas, "_needs_captcha", lambda *_args: False)
    with pytest.raises(cas.CasMfaRequired) as caught:
        cas.cas_login(session, "user", "password", CAS_CALLBACK + "?different-service=1")
    assert caught.value.challenge is None


def test_sms_request_has_fixed_endpoint_no_redirect_and_no_trust_device():
    session = session_with({"res": "success", "mobile": "private-phone"})
    assert cas.send_mfa_sms(session, challenge()) is None
    call = session.post.call_args
    assert call.args == (cas.MFA_SMS_URL,)
    assert call.kwargs["data"] == {"userName": "private-user", "authCodeTypeName": "reAuthDynamicCodeType"}
    assert call.kwargs["allow_redirects"] is False
    assert call.kwargs["timeout"] == 20
    assert call.kwargs["headers"]["referer"] == cas.MFA_URL
    session.get.assert_not_called()


@pytest.mark.parametrize("sleep_account", [None, "0", "1"])
def test_valid_sms_does_not_finish_login_or_trust_device(sleep_account):
    session = session_with({"code": "reAuth_success"})
    actual = replace(challenge(), is_sleep_account=sleep_account)
    assert cas.submit_mfa_code(session, actual, " 123456 ") is None
    call = session.post.call_args
    assert call.args == (cas.MFA_SUBMIT_URL,)
    assert call.kwargs["allow_redirects"] is False
    assert call.kwargs["timeout"] == 20
    data = call.kwargs["data"]
    assert data["service"] == CAS_CALLBACK
    assert data["dynamicCode"] == "123456"
    assert data["reAuthType"] == "3"
    assert data["isMultifactor"] == "true"
    assert all(data[key] == "" for key in ("password", "uuid", "answer1", "answer2", "otpCode"))
    assert data.get("skipTmpReAuth", "false") == "false"
    session.get.assert_not_called()


def test_after_sms_existing_session_can_exchange_callback_without_password():
    session = session_with({})
    session.post.side_effect = [
        SimpleNamespace(status_code=200, json=lambda: {"code": "reAuth_success"}),
        SimpleNamespace(status_code=200, json=lambda: {"data": {"token": "fake-business-token"}}),
    ]
    session.get.return_value = SimpleNamespace(url=CAS_CALLBACK, text="<script>var uid = 'fake-uid';</script>")
    client = ZhxgClient(session=session)
    cas.submit_mfa_code(session, challenge(), "123456")
    assert client.login("private-user", None) == "fake-business-token"
    assert client.session is session
    assert session.get.call_count == 1
    assert session.post.call_count == 2
    assert session.post.call_args_list[1].args == (f"{API_SYS}/rbac-yh/login-other",)
    assert "password" not in session.post.call_args_list[1].kwargs["json"]


def test_after_sms_expired_login_never_resubmits_password():
    session = session_with({"code": "reAuth_success"})
    session.get.return_value = SimpleNamespace(url=cas.CAS_BASE + "/login", text=PASSWORD_PAGE)
    cas.submit_mfa_code(session, challenge(), "123456")
    with pytest.raises(SecretDecryptError):
        ZhxgClient(session=session).login("private-user", None)
    assert session.post.call_count == 1


@pytest.mark.parametrize("code", ["", "abc", "１２３４５６", "123", "123456789", "1234\n5678", None, 123456])
def test_invalid_codes_do_not_reach_school(code):
    session = session_with({"code": "reAuth_success"})
    with pytest.raises(BadRequestError) as caught:
        cas.submit_mfa_code(session, challenge(), code)
    assert caught.value.code == "invalid_mfa_code"
    session.post.assert_not_called()


@pytest.mark.parametrize("action", [
    cas.send_mfa_sms, lambda session, item: cas.submit_mfa_code(session, item, "123456"),
])
@pytest.mark.parametrize("updates", [{"service": "https://attacker.invalid"}, {"reauth_type": "2"}, {"user_id": ""}])
def test_manually_invalid_challenge_cannot_send(action, updates):
    session = session_with({"code": "reAuth_success"})
    with pytest.raises(cas.MfaSessionExpired):
        action(session, replace(challenge(), **updates))
    session.post.assert_not_called()


@pytest.mark.parametrize("status", [201, 302, 400, 401, 403, 429, 500])
@pytest.mark.parametrize("send", [True, False])
def test_non_200_response_always_terminates_session(status, send):
    session = session_with({"res": "success", "code": "reAuth_success"}, status=status)
    with pytest.raises(cas.MfaSessionExpired):
        if send:
            cas.send_mfa_sms(session, challenge())
        else:
            cas.submit_mfa_code(session, challenge(), "123456")
    assert session.post.call_args.kwargs["allow_redirects"] is False


@pytest.mark.parametrize("payload", [[], None, "private-html", {}, {"code": "unexpected"},
                                      {"code": "reAuth_unauthorized"}, {"code": "sessionExpired"},
                                      {"code": "reAuth_failed", "msg": "会话已过期 private-user"}])
def test_unknown_or_expired_response_cannot_look_successful(payload):
    session = session_with(payload)
    with pytest.raises(cas.MfaSessionExpired) as caught:
        cas.submit_mfa_code(session, challenge(), "123456")
    assert "private-" not in str(caught.value)


def test_wrong_code_is_distinct_from_expired_session_and_does_not_echo_code():
    session = session_with({"code": "reAuth_failed", "msg": "123456 private-phone 验证码错误"})
    with pytest.raises(cas.MfaCodeRejected) as caught:
        cas.submit_mfa_code(session, challenge(), "123456")
    assert caught.value.code == "mfa_code_rejected"
    assert "123456" not in str(caught.value)
    assert "private-" not in str(caught.value)


def test_send_failure_does_not_echo_phone():
    session = session_with({"res": "failed", "msg": "private-phone"})
    with pytest.raises(UpstreamError) as caught:
        cas.send_mfa_sms(session, challenge())
    assert "private-" not in str(caught.value)


@pytest.mark.parametrize("send", [True, False])
def test_non_json_response_is_terminal_and_never_exposes_html(send):
    session = session_with({})
    session.post.return_value.json = Mock(side_effect=ValueError("private-html"))
    with pytest.raises(cas.MfaSessionExpired) as caught:
        if send:
            cas.send_mfa_sms(session, challenge())
        else:
            cas.submit_mfa_code(session, challenge(), "123456")
    assert "private-" not in str(caught.value)
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("send", [True, False])
def test_transport_errors_never_expose_request_data(send):
    session = session_with({})
    session.post.side_effect = requests.Timeout("private-phone dynamicCode=123456")
    with pytest.raises(UpstreamError) as caught:
        if send:
            cas.send_mfa_sms(session, challenge())
        else:
            cas.submit_mfa_code(session, challenge(), "123456")
    assert "private-" not in str(caught.value)
    assert "123456" not in str(caught.value)
    assert caught.value.__suppress_context__
