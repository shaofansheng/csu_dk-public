"""MFA 暂存、限流与账号提交边界；所有学校请求均由桩替代。"""
from __future__ import annotations

import json
import uuid
from types import SimpleNamespace

import pytest
import requests

from app import accounts, checkin, db, locks, mfa
from app.crypto import decrypt_secret, encrypt_secret
from app.csu import cas
from app.csu.zhxg import CAS_CALLBACK, ZhxgClient
from app.errors import BadRequestError, RateLimitError, SecretDecryptError, UpstreamError


class StubClient:
    def __init__(self):
        self.session = requests.Session()
        self.session.cookies.set("mfa-session", "original-session")
        self.token = ""
        self.callback_token = "confirmed-business-token"
        self.casual = "stub-casual"
        self.logins = []

    def login(self, username, password):
        self.logins.append((username, password))
        self.token = self.callback_token

    def cookies_json(self):
        return "[]"

    def submit_dk(self, **_kwargs):
        raise AssertionError("MFA must never submit a check-in")


@pytest.fixture(autouse=True)
def isolated_mfa(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("MFA tests must not contact school or submit check-ins")

    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(ZhxgClient, "submit_dk", forbidden)
    mfa.reset()
    yield
    mfa.reset()


@pytest.fixture()
def flow(monkeypatch):
    suffix = uuid.uuid4().hex
    user = db.upsert_user(f"mfa-{suffix}@example.com", "2026-11-11T20:00:00")
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(mfa, "time", SimpleNamespace(monotonic=lambda: clock.now))
    client = StubClient()
    challenge = cas.MfaChallenge(CAS_CALLBACK, "3", "true", "school-opaque-user")
    state = SimpleNamespace(
        user=user, client=client, challenge=challenge, clock=clock,
        payload={"csuUsername": "mfa-" + suffix, "password": "new-local-password"},
        sends=[], submissions=[], queries=[],
        response={"code": "200", "data": {"sfydk": 0, "dksjfw": "20:00-23:30"}},
    )

    def require_mfa(*_args, **_kwargs):
        error = cas.CasMfaRequired(challenge)
        error.client = client
        raise error

    def query(actual_client, *_args, **_kwargs):
        state.queries.append(actual_client)
        return state.response, "PA"

    monkeypatch.setattr(accounts, "verify_login", require_mfa)
    monkeypatch.setattr(cas, "send_mfa_sms", lambda session, data: state.sends.append((session, data)))
    monkeypatch.setattr(cas, "submit_mfa_code", lambda session, data, code:
                        state.submissions.append((session, data, code)))
    monkeypatch.setattr(checkin, "_query_status", query)
    yield state
    client.session.close()
    db.delete_user(user["email"])


def begin(flow, *, existing=None, update=False):
    with pytest.raises(mfa.MfaPendingError):
        if update:
            accounts.update(flow.user, existing["id"], {"password": flow.payload["password"]})
        else:
            accounts.create_or_update(flow.user, flow.payload)
    state = mfa.status(flow.user["id"])
    assert state is not None
    return state["challenge_id"]


def ready(flow, **kwargs):
    challenge_id = begin(flow, **kwargs)
    mfa.send_code(flow.user["id"], challenge_id)
    return challenge_id


def saved_account(flow):
    return db.insert_account({
        "user_id": flow.user["id"], "csu_username": flow.payload["csuUsername"],
        "password_enc": encrypt_secret("old-password"), "enabled": 1,
        "created_at": "2026-11-11T19:00:00", "updated_at": "2026-11-11T19:00:00",
    })


def assert_unsaved(flow):
    assert db.get_account_by_username(flow.user["id"], flow.payload["csuUsername"]) is None


def test_initial_mfa_only_stages_encrypted_credentials_and_does_not_send(flow):
    challenge_id = begin(flow)
    assert_unsaved(flow)
    assert flow.sends == flow.submissions == flow.queries == flow.client.logins == []
    pending = mfa._pending[flow.user["id"]]
    assert pending.client is flow.client
    assert "password" not in pending.payload
    assert pending.password_enc != flow.payload["password"]
    assert decrypt_secret(pending.password_enc) == flow.payload["password"]
    state = mfa.status(flow.user["id"])
    assert state == {
        "challenge_id": challenge_id, "username_tail": flow.payload["csuUsername"][-4:],
        "sent": False, "expires_in": 600, "retry_after": 0,
    }
    assert len(challenge_id) >= 24
    encoded = json.dumps(state)
    for secret in (flow.payload["password"], flow.payload["csuUsername"], "school-opaque-user"):
        assert secret not in encoded


def test_verify_login_preserves_the_original_client_on_mfa(flow, monkeypatch):
    monkeypatch.setattr(checkin, "ZhxgClient", lambda: flow.client)

    def challenge(*_args, **_kwargs):
        raise cas.CasMfaRequired(flow.challenge)

    monkeypatch.setattr(checkin, "cas_login", challenge)
    with pytest.raises(cas.CasMfaRequired) as raised:
        checkin.verify_login(flow.payload["csuUsername"], flow.payload["password"])
    assert raised.value.client is flow.client
    assert raised.value.challenge is flow.challenge
    assert flow.queries == []


@pytest.mark.parametrize("wrong_user", [False, True])
def test_challenge_is_bound_to_both_user_and_opaque_id(flow, wrong_user):
    challenge_id = begin(flow)
    user_id = flow.user["id"] + 100000 if wrong_user else flow.user["id"]
    supplied = challenge_id if wrong_user else "wrong-challenge"
    for action in (
        lambda: mfa.send_code(user_id, supplied),
        lambda: mfa.complete(user_id, supplied, "123456"),
        lambda: mfa.cancel(user_id, supplied),
    ):
        with pytest.raises(BadRequestError):
            action()
    assert mfa.status(flow.user["id"])["challenge_id"] == challenge_id
    assert flow.sends == flow.submissions == []


@pytest.mark.parametrize("operation", ["send", "complete", "status"])
def test_challenge_expires_after_ten_minutes(flow, operation):
    challenge_id = ready(flow)
    flow.clock.now += 600
    if operation == "status":
        assert mfa.status(flow.user["id"]) is None
    else:
        with pytest.raises(BadRequestError):
            if operation == "send":
                mfa.send_code(flow.user["id"], challenge_id)
            else:
                mfa.complete(flow.user["id"], challenge_id, "123456")
    assert mfa.status(flow.user["id"]) is None
    assert len(flow.sends) == 1
    assert flow.submissions == []
    assert_unsaved(flow)


def test_sms_reuses_session_and_enforces_two_minute_cooldown(flow):
    challenge_id = ready(flow)
    assert flow.sends == [(flow.client.session, flow.challenge)]
    assert flow.client.session.cookies.get("mfa-session") == "original-session"
    flow.clock.now += 119.9
    with pytest.raises(RateLimitError):
        mfa.send_code(flow.user["id"], challenge_id)
    assert len(flow.sends) == 1
    flow.clock.now += 0.1
    mfa.send_code(flow.user["id"], challenge_id)
    assert len(flow.sends) == 2


def test_sms_timeout_still_limits_resend_and_allows_received_code(flow, monkeypatch):
    challenge_id = begin(flow)
    attempts = []

    def timeout(session, challenge):
        attempts.append((session, challenge))
        raise requests.Timeout("opaque upstream details")

    monkeypatch.setattr(cas, "send_mfa_sms", timeout)
    with pytest.raises(UpstreamError, match="暂未确认"):
        mfa.send_code(flow.user["id"], challenge_id)
    assert mfa.status(flow.user["id"])["sent"] is True
    with pytest.raises(RateLimitError):
        mfa.send_code(flow.user["id"], challenge_id)
    assert len(attempts) == 1
    result = mfa.complete(flow.user["id"], challenge_id, "123456")
    assert db.get_account_by_id(result["account_id"]) is not None


def test_sms_requests_have_a_total_limit(flow):
    challenge_id = begin(flow)
    for _ in range(3):
        mfa.send_code(flow.user["id"], challenge_id)
        flow.clock.now += 120
    with pytest.raises(RateLimitError):
        mfa.send_code(flow.user["id"], challenge_id)
    assert len(flow.sends) == 3


def test_verification_requires_explicit_send(flow):
    challenge_id = begin(flow)
    with pytest.raises(BadRequestError, match="请先"):
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert flow.submissions == []
    assert_unsaved(flow)


@pytest.mark.parametrize("code", ["", "123", "123456789", "１２３４５６", "1234x6"])
def test_malformed_codes_do_not_reach_school_or_consume_attempts(flow, code):
    challenge_id = ready(flow)
    with pytest.raises(BadRequestError):
        mfa.complete(flow.user["id"], challenge_id, code)
    assert flow.submissions == []
    assert mfa._pending[flow.user["id"]].attempts == 0


def test_three_school_rejections_destroy_challenge(flow, monkeypatch):
    challenge_id = ready(flow)
    attempts = []

    def rejected(session, challenge, code):
        attempts.append((session, challenge, code))
        raise cas.MfaCodeRejected()

    monkeypatch.setattr(cas, "submit_mfa_code", rejected)
    for attempt in range(3):
        with pytest.raises(BadRequestError):
            mfa.complete(flow.user["id"], challenge_id, "123456")
        assert (mfa.status(flow.user["id"]) is not None) == (attempt < 2)
    with pytest.raises(BadRequestError):
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert len(attempts) == 3
    assert flow.client.logins == flow.queries == []
    assert_unsaved(flow)


@pytest.mark.parametrize("phase", ["send", "submit"])
def test_school_expiration_destroys_pending_challenge(flow, monkeypatch, phase):
    challenge_id = begin(flow)

    def expired(*_args):
        raise cas.MfaSessionExpired()

    if phase == "send":
        monkeypatch.setattr(cas, "send_mfa_sms", expired)
        with pytest.raises(cas.MfaSessionExpired):
            mfa.send_code(flow.user["id"], challenge_id)
    else:
        mfa.send_code(flow.user["id"], challenge_id)
        monkeypatch.setattr(cas, "submit_mfa_code", expired)
        with pytest.raises(BadRequestError):
            mfa.complete(flow.user["id"], challenge_id, "123456")
    assert mfa.status(flow.user["id"]) is None
    assert_unsaved(flow)


@pytest.mark.parametrize("action", ["cancel", "replace", "invalidate", "reset"])
def test_old_challenge_cannot_be_used_after_removal_or_replacement(flow, action):
    original = ready(flow)
    if action == "cancel":
        mfa.cancel(flow.user["id"], original)
    elif action == "replace":
        replacement = begin(flow)
        assert replacement != original
    elif action == "invalidate":
        mfa.invalidate(flow.user["id"])
    else:
        mfa.reset()
    with pytest.raises(BadRequestError):
        mfa.complete(flow.user["id"], original, "123456")
    assert flow.submissions == []
    assert_unsaved(flow)


@pytest.mark.parametrize("business_code", ["200", "331"])
def test_confirmed_business_status_saves_encrypted_password_without_checkin(flow, business_code):
    challenge_id = ready(flow)
    if business_code == "331":
        flow.response = {"code": "331", "msg": "今日暂无任务"}
    result = mfa.complete(flow.user["id"], challenge_id, " 123456 ")
    account = db.get_account_by_id(result["account_id"])
    assert result["verify"] == {"ok": True}
    assert account["password_enc"] != flow.payload["password"]
    assert decrypt_secret(account["password_enc"]) == flow.payload["password"]
    assert account["token"] == flow.client.callback_token
    assert db.list_records(account["id"]) == []
    assert flow.client.logins == [(flow.payload["csuUsername"], None)]
    assert flow.submissions == [(flow.client.session, flow.challenge, "123456")]
    assert flow.queries == [flow.client]
    assert mfa.status(flow.user["id"]) is None
    if business_code == "200":
        assert (account["checkin_start"], account["checkin_end"]) == ("20:00", "23:30")


@pytest.mark.parametrize("failure", ["business_error", "missing_data", "invalid_data", "missing_token"])
def test_mfa_success_alone_does_not_save_unconfirmed_business_session(flow, failure):
    challenge_id = ready(flow)
    if failure == "business_error":
        flow.response = {"code": "403", "data": {}}
    elif failure == "missing_data":
        flow.response = {"code": "200"}
    elif failure == "invalid_data":
        flow.response = {"code": "200", "data": []}
    else:
        flow.client.callback_token = ""
    with pytest.raises(UpstreamError):
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert_unsaved(flow)


def test_business_retry_reuses_verified_session_without_resubmitting_code(flow, monkeypatch):
    challenge_id = ready(flow)
    calls = []

    def query(client):
        calls.append(client)
        if len(calls) == 1:
            raise requests.Timeout("do not expose upstream session details")
        return flow.response, "PA"

    monkeypatch.setattr(checkin, "_query_status", query)
    with pytest.raises(UpstreamError) as failure:
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert "upstream session" not in str(failure.value)
    assert_unsaved(flow)
    result = mfa.complete(flow.user["id"], challenge_id, "123456")
    assert db.get_account_by_id(result["account_id"]) is not None
    assert len(flow.submissions) == len(flow.client.logins) == 1
    assert len(calls) == 2


def test_expiration_during_network_wait_prevents_save(flow, monkeypatch):
    challenge_id = ready(flow)

    def query(_client):
        flow.clock.now += 600
        return flow.response, "PA"

    monkeypatch.setattr(checkin, "_query_status", query)
    with pytest.raises(BadRequestError):
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert_unsaved(flow)
    assert mfa.status(flow.user["id"]) is None


@pytest.mark.parametrize("failure", ["password_required", "mfa_required"])
def test_callback_returning_to_authentication_destroys_challenge(flow, monkeypatch, failure):
    challenge_id = ready(flow)

    def requires_authentication(*_args):
        if failure == "password_required":
            raise SecretDecryptError("No password available for another CAS submission")
        raise cas.CasMfaRequired(flow.challenge)

    monkeypatch.setattr(flow.client, "login", requires_authentication)
    with pytest.raises(BadRequestError):
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert mfa.status(flow.user["id"]) is None
    assert_unsaved(flow)
    assert flow.queries == []


@pytest.mark.parametrize("update", [False, True])
def test_existing_password_changes_only_after_completed_mfa(flow, update):
    original = saved_account(flow)
    challenge_id = ready(flow, existing=original, update=update)
    waiting = db.get_account_by_id(original["id"])
    assert decrypt_secret(waiting["password_enc"]) == "old-password"
    assert waiting["auth_error"] == "other"
    assert original["id"] not in {account["id"] for account in db.all_enabled_accounts()}
    result = mfa.complete(flow.user["id"], challenge_id, "123456")
    assert result["account_id"] == original["id"]
    saved = db.get_account_by_id(original["id"])
    assert decrypt_secret(saved["password_enc"]) == flow.payload["password"]
    assert saved["auth_error"] == ""
    assert saved["enabled"] == 1
    assert db.count_accounts(flow.user["id"]) == 1
    assert db.list_records(original["id"]) == []


@pytest.mark.parametrize("initial_error,explicit_enabled,expected", [
    ("", None, 0),
    ("bad_credentials", None, 1),
    ("bad_credentials", False, 0),
])
def test_mfa_recovery_preserves_the_account_enable_intent(flow, initial_error, explicit_enabled, expected):
    original = saved_account(flow)
    db.update_account(original["id"], {"enabled": 0, "auth_error": initial_error})
    if explicit_enabled is not None:
        flow.payload["enabled"] = explicit_enabled
    challenge_id = ready(flow, existing=original)
    assert db.get_account_by_id(original["id"])["enabled"] == 0
    mfa.complete(flow.user["id"], challenge_id, "123456")
    saved = db.get_account_by_id(original["id"])
    assert saved["enabled"] == expected
    assert saved["auth_error"] == ""
    assert decrypt_secret(saved["password_enc"]) == flow.payload["password"]


def test_existing_account_can_complete_using_its_saved_password(flow):
    original = saved_account(flow)
    flow.payload.pop("password")
    challenge_id = ready(flow, existing=original)
    result = mfa.complete(flow.user["id"], challenge_id, "123456")
    assert decrypt_secret(db.get_account_by_id(result["account_id"])["password_enc"]) == "old-password"


@pytest.mark.parametrize("update", [False, True])
def test_existing_account_remains_locked_while_staging_mfa(flow, monkeypatch, update):
    original = saved_account(flow)
    remember = mfa.remember
    observed = []

    def remember_under_account_lock(*args, **kwargs):
        with locks._registry:
            entry = locks._locks.get(f"account:{original['id']}")
            assert entry is not None and entry["lock"].locked()
        assert kwargs["existing"]["id"] == original["id"]
        observed.append(True)
        return remember(*args, **kwargs)

    monkeypatch.setattr(mfa, "remember", remember_under_account_lock)
    begin(flow, existing=original, update=update)
    assert observed == [True]
    assert mfa._pending[flow.user["id"]].existing_id == original["id"]


@pytest.mark.parametrize("update", [False, True])
def test_deleted_account_during_mfa_staging_is_not_treated_as_new(flow, monkeypatch, update):
    original = saved_account(flow)
    set_auth_error = db.set_auth_error

    def disappear_before_readback(account_id, kind):
        result = set_auth_error(account_id, kind)
        db.delete_account(flow.user["id"], account_id)
        return result

    monkeypatch.setattr(db, "set_auth_error", disappear_before_readback)
    with pytest.raises(BadRequestError):
        if update:
            accounts.update(flow.user, original["id"], {"password": flow.payload["password"]})
        else:
            accounts.create_or_update(flow.user, flow.payload)
    assert mfa.status(flow.user["id"]) is None
    assert_unsaved(flow)
    assert db.count_accounts(flow.user["id"]) == 0
    assert flow.sends == flow.submissions == flow.queries == []


@pytest.mark.parametrize("change", ["delete", "enabled", "password", "not_before", "timestamp"])
@pytest.mark.parametrize("during_query", [False, True])
def test_changed_existing_account_cannot_commit_stale_mfa(flow, monkeypatch, change, during_query):
    original = saved_account(flow)
    challenge_id = ready(flow, existing=original)

    def mutate():
        if change == "delete":
            db.delete_account(flow.user["id"], original["id"])
        else:
            fields = {
                "enabled": {"enabled": 0},
                "password": {"password_enc": encrypt_secret("changed-elsewhere")},
                "not_before": {"not_before": "21:00"},
                "timestamp": {"updated_at": "2026-11-12T00:00:00"},
            }[change]
            db.update_account(original["id"], fields)

    if during_query:
        def query(_client):
            mutate()
            return flow.response, "PA"

        monkeypatch.setattr(checkin, "_query_status", query)
    else:
        mutate()
    with pytest.raises(BadRequestError):
        mfa.complete(flow.user["id"], challenge_id, "123456")
    assert mfa.status(flow.user["id"]) is None
    account = db.get_account_by_id(original["id"])
    if change == "delete":
        assert account is None
    else:
        assert decrypt_secret(account["password_enc"]) != flow.payload["password"]
        assert account["token"] == ""
    if not during_query:
        assert flow.submissions == []
