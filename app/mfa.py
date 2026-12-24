"""本人手动完成学校短信认证；未完成的账号只暂存在内存中。"""
from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from . import db
from .crypto import encrypt_secret
from .csu import cas
from .csu.zhxg import CAS_CALLBACK
from .errors import AppError, BadRequestError, RateLimitError, SecretDecryptError, UpstreamError
from .locks import lock_for

TTL = 600
SEND_COOLDOWN = 120
MAX_SENDS = 3
MAX_ATTEMPTS = 3
MAX_PENDING = 100


class MfaPendingError(AppError):
    status = 409
    code = "mfa_required"
    expose = True

    def __init__(self):
        super().__init__("学校要求本人完成二次认证，请在本地管理页面申请并填写学校短信验证码；账号暂未保存")


@dataclass(repr=False)
class Pending:
    user: dict
    username: str
    password_enc: str
    payload: dict
    client: Any
    challenge: Any
    source: str
    ip: str | None
    existing_id: int | None
    identity: tuple | None
    recover_enabled: bool = False
    challenge_id: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    expires: float = field(default_factory=lambda: time.monotonic() + TTL)
    sent_at: float | None = None
    sends: int = 0
    attempts: int = 0
    verified: bool = False


_registry = threading.Lock()
_pending: dict[int, Pending] = {}


def account_identity(account: dict) -> tuple:
    return tuple(account.get(key) for key in (
        "id", "user_id", "csu_username", "password_enc", "updated_at", "enabled", "not_before",
    ))


def invalidate(user_id: int) -> None:
    """内部调用者已持有用户添加锁；取消只销毁内存挑战，不删除账号。"""
    with _registry:
        _pending.pop(user_id, None)


def reset() -> None:
    with _registry:
        _pending.clear()


def sweep() -> int:
    now = time.monotonic()
    with _registry:
        expired = [uid for uid, pending in _pending.items() if pending.expires <= now]
        for uid in expired:
            _pending.pop(uid, None)
        return len(expired)


def remember(user: dict, payload: dict, client, challenge, *, existing: dict | None = None,
             ip: str | None = None, source: str = "api") -> None:
    """由账号服务在添加锁内调用，不发送短信，不写入未认证账号。"""
    if client is None or challenge is None or challenge.service != CAS_CALLBACK:
        raise BadRequestError("学校要求二次认证，但本次页面参数不支持短信接续；账号未保存，请勿连续重试")
    username = str(payload.get("csuUsername") or "").strip()
    password = payload.get("password")
    password_enc = encrypt_secret(str(password)) if password else (existing or {}).get("password_enc")
    if not username or not password_enc:
        raise BadRequestError("认证信息不完整，请重新添加或编辑账号")
    recover_enabled = bool(existing and existing.get("auth_error") == "bad_credentials"
                           and payload.get("enabled") is None)
    if existing:
        # 暂停调度对此账号的密码重试，自动开关保持不变。
        db.set_auth_error(existing["id"], "other")
        existing = db.get_account(user["id"], existing["id"])
        if existing is None:
            raise BadRequestError("账号已不存在，请重新添加账号后认证")
    sweep()
    pending = Pending(
        user=dict(user), username=username, password_enc=password_enc,
        payload={k: v for k, v in payload.items() if k in {"enabled", "notBefore"}},
        client=client, challenge=challenge, source=source, ip=ip,
        existing_id=existing["id"] if existing else None,
        identity=account_identity(existing) if existing else None,
        recover_enabled=recover_enabled,
    )
    with _registry:
        if user["id"] not in _pending and len(_pending) >= MAX_PENDING:
            raise AppError("待认证会话较多，请稍后再试", status=503, expose=True)
        _pending[user["id"]] = pending


def _get(user_id: int, challenge_id: str) -> Pending:
    sweep()
    with _registry:
        pending = _pending.get(user_id)
    if pending is None or not secrets.compare_digest(pending.challenge_id, str(challenge_id)):
        raise BadRequestError("认证会话已过期或已取消，请重新添加或编辑账号")
    if pending.existing_id is not None:
        account = db.get_account(user_id, pending.existing_id)
        if account is None or account_identity(account) != pending.identity:
            invalidate(user_id)
            raise BadRequestError("账号信息已变化，请重新添加或编辑账号后认证")
    return pending


def status(user_id: int) -> dict | None:
    sweep()
    with _registry:
        pending = _pending.get(user_id)
    if pending is None:
        return None
    try:
        pending = _get(user_id, pending.challenge_id)
    except BadRequestError:
        return None
    now = time.monotonic()
    retry_after = max(0, int(pending.sent_at + SEND_COOLDOWN - now) + 1) if pending.sent_at is not None else 0
    return {"challenge_id": pending.challenge_id, "username_tail": pending.username[-4:],
            "sent": pending.sent_at is not None, "expires_in": max(0, int(pending.expires - now)),
            "retry_after": retry_after}


def cancel(user_id: int, challenge_id: str | None = None) -> None:
    with lock_for(f"add:{user_id}"):
        if challenge_id is not None:
            _get(user_id, challenge_id)
        invalidate(user_id)


def send_code(user_id: int, challenge_id: str) -> None:
    with lock_for(f"add:{user_id}"):
        pending = _get(user_id, challenge_id)
        now = time.monotonic()
        if pending.sent_at is not None and now - pending.sent_at < SEND_COOLDOWN:
            remaining = max(1, int(SEND_COOLDOWN - (now - pending.sent_at)) + 1)
            raise RateLimitError("短信已请求，请稍候再发送；若已收到，可直接填写验证码", remaining)
        if pending.sends >= MAX_SENDS:
            raise RateLimitError("本次认证的短信请求次数已达上限，请稍后重新添加账号", TTL)
        pending.sent_at = now  # 超时也可能已经发送，仍计入冷却和次数。
        pending.sends += 1
        try:
            cas.send_mfa_sms(pending.client.session, pending.challenge)
        except cas.MfaSessionExpired:
            invalidate(user_id)
            raise
        except requests.RequestException:
            raise UpstreamError("学校短信请求暂未确认；若已收到，可填写验证码，否则请稍候重试") from None


def complete(user_id: int, challenge_id: str, code: str) -> dict:
    from . import accounts, checkin

    code = str(code).strip()
    if not re.fullmatch(r"[0-9]{4,8}", code):
        raise BadRequestError("请输入学校短信中的4至8位数字验证码")
    with lock_for(f"add:{user_id}"):
        pending = _get(user_id, challenge_id)
        if pending.sent_at is None:
            raise BadRequestError("请先点击获取学校短信验证码")
        if pending.attempts >= MAX_ATTEMPTS and not pending.verified:
            invalidate(user_id)
            raise BadRequestError("验证码尝试次数已达上限，请重新添加或编辑账号")
        try:
            if not pending.verified:
                pending.attempts += 1
                cas.submit_mfa_code(pending.client.session, pending.challenge, code)
                pending.verified = True
            # 只复用已完成二次认证的会话换取业务凭据；不再次提交密码。
            if not pending.client.token:
                pending.client.login(pending.username, None)
            response, _ = checkin._query_status(pending.client)
            business_code = str(response.get("code") or "")
            if (business_code not in checkin.BUSINESS_CODES
                    or (business_code == checkin.OK_CODE and not isinstance(response.get("data"), dict))
                    or not pending.client.token):
                raise UpstreamError("学校业务状态尚未确认，账号未保存；请稍候再次确认")
            _get(user_id, challenge_id)  # 网络等待后再次验证有效期及账号是否变化。
            probe = {"data": response.get("data") or {}, "session": {
                "token": pending.client.token, "casual": pending.client.casual,
                "cookies": pending.client.cookies_json(),
            }}
            result = accounts._save_mfa_verified_locked(pending, probe)
            checkin._guard_clear(pending.username, user_id, pending.ip)
            invalidate(user_id)
            return result
        except (cas.MfaSessionExpired, cas.CasMfaRequired, SecretDecryptError):
            invalidate(user_id)
            raise BadRequestError("学校认证会话已失效或仍要求认证，请重新添加或编辑账号") from None
        except cas.MfaCodeRejected:
            if pending.attempts >= MAX_ATTEMPTS:
                invalidate(user_id)
                raise BadRequestError("验证码尝试次数已达上限，请重新添加或编辑账号") from None
            raise
        except requests.RequestException:
            raise UpstreamError("学校认证请求暂未确认，请稍候重试；账号尚未保存") from None
        except AppError:
            raise
        except Exception:  # noqa: BLE001 - 不回显可能包含上游会话信息的异常原文
            invalidate(user_id)
            raise UpstreamError("学校认证未完成，请重新添加或编辑账号后再试") from None
