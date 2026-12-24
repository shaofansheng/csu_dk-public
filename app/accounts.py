"""账号管理。"""
from __future__ import annotations

import sqlite3

from . import config as cfg
from . import db
from .checkin import ENTRY_CREATE, ENTRY_UPDATE, mark_auth_failure, verify_login
from .clock import local_now, to_local_iso
from .crypto import decrypt_secret, encrypt_secret
from .csu.cas import CasMfaRequired
from .domain import AuthError, CheckinStatus, Trigger
from .errors import AppError, BadRequestError
from .locks import lock_for
from .log import EnabledChangeSource, log_account_enabled_changed, log_event
from .notifications import reset_not_before
from .redaction import scrub_detail
from .validate import not_before_error, parse_hm, parse_window

_USERNAME_BOUND_MESSAGE = "该学号已绑定至其他用户"
_USERNAME_BOUND_DB_ERROR = "accounts.csu_username already bound"


def _now_iso() -> str:
    return to_local_iso(local_now(cfg.config.tz))


def _probe(username: str, password: str | None, existing: dict | None, *,
           entry: str, user_id: int, ip: str | None = None) -> dict | None:
    candidate = password or (decrypt_secret(existing["password_enc"]) if existing else None)
    if not candidate:
        return None
    try:
        return verify_login(username, candidate, entry=entry, user_id=user_id,
                            account_id=(existing or {}).get("id"), ip=ip)
    except (AppError, CasMfaRequired):
        raise
    except Exception as error:
        # 分类保留原始异常，对外只显示脱敏文本。
        raise AppError(f"验证失败，未保存：{scrub_detail(str(error))}", status=400, expose=True) from error


def _recovering_from_bad_credentials(existing: dict | None, payload: dict) -> bool:
    return (existing is not None and payload.get("enabled") is None
            and existing.get("auth_error") == AuthError.BAD_CREDENTIALS)


def _session_fields(probe: dict | None) -> dict:
    session = (probe or {}).get("session") or {}
    if not session.get("token"):
        return {}
    data = (probe or {}).get("data") or {}
    window = parse_window(data.get("dksjfw"))
    fields = {
        "token": session["token"],
        "casual": session["casual"],
        "cookies": session["cookies"],
        "token_at": _now_iso(),
        "auth_error": "",
        "lx": str(data.get("lx") or ""),
    }
    if window:
        fields.update(checkin_start=window[0], checkin_end=window[1])
    return fields


def _insert_account(row: dict) -> dict:
    try:
        return db.insert_account(row)
    except sqlite3.IntegrityError as error:
        if _USERNAME_BOUND_DB_ERROR in str(error):
            raise AppError(_USERNAME_BOUND_MESSAGE, status=409, expose=True) from error
        if "UNIQUE constraint failed" in str(error):
            raise AppError("该学号已经添加过了", status=409, expose=True) from error
        raise


def create_or_update(user: dict, payload: dict, *, ip: str | None = None,
                     source: EnabledChangeSource = "api") -> dict:
    """按用户检查账号配额，已有账号与打卡共用账号锁。"""
    with lock_for(f"add:{user['id']}"):
        from . import mfa

        mfa.invalidate(user["id"])
        try:
            return _create_or_update_locked(user, payload, ip=ip, source=source)
        except CasMfaRequired as error:
            mfa.remember(user, payload, getattr(error, "client", None), error.challenge,
                         ip=ip, source=source)
            raise mfa.MfaPendingError() from None


def _create_or_update_locked(user: dict, payload: dict, *, ip: str | None,
                             source: EnabledChangeSource) -> dict:
    csu_username = str(payload.get("csuUsername") or "").strip()
    if not csu_username:
        raise BadRequestError("缺少学号")

    existing = db.get_account_by_username(user["id"], csu_username)
    if existing:
        with lock_for(f"account:{existing['id']}"):
            account = _must_account(user, existing["id"])
            try:
                _update_locked(account, payload, ip=ip, source=source, verify_saved_password=True)
            except CasMfaRequired as error:
                from . import mfa

                mfa.remember(user, payload, getattr(error, "client", None), error.challenge,
                             existing=account, ip=ip, source=source)
                raise mfa.MfaPendingError() from None
        return {"account_id": existing["id"], "verify": {"ok": True}}

    password = str(payload["password"]) if payload.get("password") else None
    if not password:
        raise BadRequestError("请填写密码")
    if db.count_accounts(user["id"]) >= cfg.config.max_accounts_per_user:
        raise BadRequestError(f"最多只能托管 {cfg.config.max_accounts_per_user} 个账号，请先删除不用的")

    _not_before_fields(payload)  # 在学校请求前校验格式。
    probe = _probe(csu_username, password, None, entry=ENTRY_CREATE, user_id=user["id"], ip=ip)
    return _save_new_verified(user, csu_username, encrypt_secret(password), payload, probe)


def _save_new_verified(user: dict, csu_username: str, password_enc: str,
                       payload: dict, probe: dict | None) -> dict:
    """已验证学校会话后建号；调用者持有用户添加锁，重新检查配额与唯一性。"""
    if db.count_accounts(user["id"]) >= cfg.config.max_accounts_per_user:
        raise BadRequestError(f"最多只能托管 {cfg.config.max_accounts_per_user} 个账号，请先删除不用的")
    if db.account_username_taken(csu_username):
        raise AppError(_USERNAME_BOUND_MESSAGE, status=409, expose=True)

    not_before = _not_before_fields(payload)
    session_fields = _session_fields(probe)
    error = not_before_error({**session_fields, **not_before})
    if error:
        raise BadRequestError(error)

    now = _now_iso()
    created = _insert_account({
        "user_id": user["id"], "csu_username": csu_username, "password_enc": password_enc,
        "enabled": int(payload.get("enabled") is not False), "dkdz": "",
        **session_fields, **not_before, "created_at": now, "updated_at": now,
    })
    data = (probe or {}).get("data") or {}
    if data.get("sfydk"):
        with db.transaction():
            db.add_record(created["id"], now, Trigger.MANUAL, CheckinStatus.SKIPPED, "今日已打卡", data.get("dksj"))
            db.update_account(created["id"], {
                "last_run_at": now, "last_status": CheckinStatus.SKIPPED, "last_message": "今日已打卡",
            })
    return {"account_id": created["id"], "verify": {"ok": True}}


def update(user: dict, account_id: int, payload: dict, *, ip: str | None = None) -> dict:
    from . import mfa

    with lock_for(f"add:{user['id']}"), lock_for(f"account:{account_id}"):
        account = _must_account(user, account_id)
        mfa.invalidate(user["id"])
        try:
            _update_locked(account, payload, ip=ip, source="api")
        except CasMfaRequired as error:
            mfa.remember(user, {**payload, "csuUsername": account["csu_username"]},
                         getattr(error, "client", None), error.challenge, existing=account, ip=ip)
            raise mfa.MfaPendingError() from None
    return {"account_id": account_id}


def _save_mfa_verified_locked(pending, probe: dict) -> dict:
    """MFA 服务持有用户添加锁；只有业务回查确认后才调用。"""
    from . import mfa

    if pending.existing_id is None:
        return _save_new_verified(pending.user, pending.username, pending.password_enc, pending.payload, probe)
    with lock_for(f"account:{pending.existing_id}"):
        account = _must_account(pending.user, pending.existing_id)
        if mfa.account_identity(account) != pending.identity:
            raise BadRequestError("账号信息已变化，请重新添加或编辑账号后认证")
        fields = {**_not_before_fields(pending.payload), **_session_fields(probe),
                  "password_enc": pending.password_enc}
        if pending.payload.get("enabled") is not None:
            fields["enabled"] = int(bool(pending.payload["enabled"]))
        elif pending.recover_enabled:
            fields["enabled"] = 1
        error = not_before_error({**account, **fields})
        if error:
            raise BadRequestError(error)
        _save_changes(account, fields, pending.source)
        return {"account_id": account["id"], "verify": {"ok": True}}


def _must_account(user: dict, account_id: int) -> dict:
    account = db.get_account(user["id"], account_id)
    if not account:
        raise AppError("账号不存在", status=404, expose=True)
    return account


def _update_locked(account: dict, payload: dict, *, ip: str | None, source: EnabledChangeSource,
                    verify_saved_password: bool = False) -> None:
    fields: dict = _not_before_fields(payload)
    if payload.get("enabled") is not None:
        fields["enabled"] = int(bool(payload["enabled"]))

    password = str(payload["password"]) if payload.get("password") else None
    if password or verify_saved_password:
        try:
            probe = _probe(account["csu_username"], password, account,
                           entry=ENTRY_UPDATE, user_id=account["user_id"], ip=ip)
        except AppError as error:
            if password is None:
                cause = error.__cause__ or error
                mark_auth_failure(account["id"], cause, str(cause))
            raise
        if password:
            fields["password_enc"] = encrypt_secret(password)
        fields.update(_session_fields(probe) or {"auth_error": ""})
        if probe is not None and _recovering_from_bad_credentials(account, payload):
            fields["enabled"] = 1
    if "not_before" in fields:
        error = not_before_error({**account, **fields})
        if error:
            raise BadRequestError(error)
    _save_changes(account, fields, source)


def _not_before_fields(payload: dict) -> dict:
    if "notBefore" not in payload:
        return {}
    value = str(payload.get("notBefore") or "").strip()
    if value:
        hours, minutes = parse_hm(value)
        value = f"{hours:02d}:{minutes:02d}"
    return {"not_before": value or None}


def _save_changes(account: dict, fields: dict, source: EnabledChangeSource) -> None:
    changes = {key: value for key, value in fields.items() if value != account.get(key)}
    if not changes:
        return
    with db.transaction():
        reset = reset_not_before(account, changes)
        db.update_account(account["id"], {**changes, "updated_at": _now_iso()})
    if reset:
        log_event("account.not_before_reset", account_id=account["id"], not_before=account["not_before"])
    if "enabled" in changes:
        log_account_enabled_changed(user_id=account["user_id"], account_id=account["id"],
                                    username=account.get("csu_username") or "",
                                    enabled=bool(changes["enabled"]), source=source)


def set_enabled(user: dict, account_id: int, enabled: bool, *, source: EnabledChangeSource) -> bool:
    return _change_enabled(user, account_id, enabled, source=source)


def toggle_enabled(user: dict, account_id: int, *, source: EnabledChangeSource) -> bool:
    return _change_enabled(user, account_id, None, source=source)


def _change_enabled(user: dict, account_id: int, enabled: bool | None, *, source: EnabledChangeSource) -> bool:
    with lock_for(f"account:{account_id}"):
        account = db.get_account(user["id"], account_id)
        if not account:
            return False
        value = int(not account["enabled"] if enabled is None else enabled)
        _save_changes(account, {"enabled": value}, source)
        return True


def delete(user: dict, account_id: int) -> bool:
    """删除账号并记录审计日志。"""
    with lock_for(f"account:{account_id}"):
        account = db.get_account(user["id"], account_id)
        if not account or not db.delete_account(user["id"], account_id):
            return False
        log_event("account.deleted", account_id=account_id, user_id=user["id"],
                  csu_username_tail=(account.get("csu_username") or "")[-4:])
        return True
