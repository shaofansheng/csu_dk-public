"""CAS 登录与密码加密。"""
from __future__ import annotations

import base64
import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from .. import config as cfg
from ..errors import AppError, BadRequestError, SecretDecryptError, UpstreamError
from ..log import log_event
from ..permissions import harden_dir, harden_file
from . import ocr

CAS_BASE = "https://ca.csu.edu.cn/authserver"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)

_AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"
_AES_LENGTHS = {16: AES, 24: AES, 32: AES}

MAX_CAPTCHA_ATTEMPTS = 2

_IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF", b"II*\x00", b"MM\x00*")

CAPTCHA_URL = f"{CAS_BASE}/getCaptcha.htl"
MFA_URL = f"{CAS_BASE}/reAuthCheck/reAuthLoginView.do"
MFA_SMS_URL = f"{CAS_BASE}/dynamicCode/getDynamicCodeByReauth.do"
MFA_SUBMIT_URL = f"{CAS_BASE}/reAuthCheck/reAuthSubmit.do"
MFA_TIMEOUT = 20


@dataclass(frozen=True)
class MfaChallenge:
    """仅保存学校页面中经过校验的参数，不保存页面、密码或验证码。"""

    service: str
    reauth_type: str
    is_multifactor: str
    user_id: str = field(repr=False)
    is_sleep_account: str | None = None


class CasIpFrozenError(Exception):
    frozen = True


class CasMfaRequired(RuntimeError):
    """学校要求本人完成二次认证；不将它当作图形验证码错误重试。"""

    def __init__(self, challenge: MfaChallenge | None = None):
        self.challenge = challenge
        detail = ("请在本地页面继续短信验证" if challenge is not None
                  else "本次认证参数不完整或方式暂不支持，请在学校官方页面完成认证")
        super().__init__(f"学校要求本人完成二次认证；{detail}，登录尚未完成，请勿反复提交密码")


class MfaSessionExpired(AppError):
    """会话不能安全继续，调用方必须丢弃暂存的客户端和挑战。"""

    status = 409
    code = "mfa_session_expired"
    expose = True

    def __init__(self):
        super().__init__("学校二次认证会话已失效或响应异常，请重新准备认证")


class MfaCodeRejected(BadRequestError):
    """验证码未通过；调用方可在限定次数内保留原会话。"""

    def __init__(self):
        super().__init__("学校未通过验证码校验，请检查短信验证码", code="mfa_code_rejected")


class _CaptchaRejected(Exception):
    """验证码被拒。"""


def _random_from(chars: str, length: int) -> str:
    return "".join(secrets.choice(chars) for _ in range(length))


def encrypt_password(password: str, salt: str) -> str:
    key = salt.encode()
    if len(key) not in (16, 24, 32):
        raise ValueError(f"pwdEncryptSalt 长度异常：{len(key)}")
    plain = (_random_from(_AES_CHARS, 64) + password).encode()
    cipher = AES.new(key, AES.MODE_CBC, _random_from(_AES_CHARS, 16).encode())
    return base64.b64encode(cipher.encrypt(pad(plain, AES.block_size))).decode()


def input_value(html: str, field_id: str) -> str | None:
    """优先读取密码登录表单，避免其他登录方式的重复 ID 干扰。"""
    soup = BeautifulSoup(html, "html.parser")
    form = soup.find("form", id="pwdFromId")
    scope = form if form is not None else soup
    tag = scope.find("input", id=field_id)
    if tag is None:
        tag = scope.find("input", attrs={"name": field_id})
    value = tag.get("value") if tag else None
    return str(value) if value is not None else None


def error_tip(html: str) -> str | None:
    """读取 CAS 错误提示。"""
    node = BeautifulSoup(html, "html.parser").select_one("#showErrorTip")
    if not node:
        return None
    return " ".join(node.get_text(" ", strip=True).split()) or None


def detect_ip_frozen(html: str) -> CasIpFrozenError | None:
    text = str(html or "")
    if "IP冻结" in text or "已被冻结" in text:
        detail = re.search(r"您的IP[（(]([^）)]+)[）)]", text)
        suffix = f"（{detail.group(1)}）" if detail else ""
        return CasIpFrozenError(f"学校统一身份认证已冻结本机 IP{suffix}：多次无效登录会触发风控，请稍后再试")
    return None


_CAS_ERRORS = {
    "badCredentials": ("密码错误", "密码有误", "用户名或密码错"),
    "inactive": ("未激活",),
    "locked": ("锁定",),
    "mfa": ("二次认证", "多因子认证"),
    "captcha": ("验证码",),
    "sessionExpired": ("会话已失效", "会话失效"),
}


def classify_error(text: str = "") -> str | None:
    for kind, patterns in _CAS_ERRORS.items():
        if any(pattern in text for pattern in patterns):
            return kind
    return None


def _is_cas_host(url: str) -> bool:
    return url.startswith((CAS_BASE, "https://ca.csu.edu.cn/"))


def _valid_mfa_service(service: str) -> bool:
    if not isinstance(service, str):
        return False
    try:
        parsed = urlsplit(service)
        return (parsed.scheme == "https" and parsed.hostname == "zhxg.csu.edu.cn"
                and parsed.port in (None, 443) and parsed.username is None and parsed.password is None
                and not parsed.fragment and len(service) <= 2048)
    except ValueError:
        return False


def _mfa_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate MFA field")
        result[key] = value
    return result


def _parse_mfa_challenge(html: str, service: str) -> MfaChallenge | None:
    if not _valid_mfa_service(service):
        return None
    matches = list(re.finditer(r"\breAuthParams\s*=\s*", html))
    if len(matches) != 1:
        return None
    try:
        # 不执行页面脚本；只解析大小受限的 JSON 对象。
        params, _ = json.JSONDecoder(object_pairs_hook=_mfa_json_object).raw_decode(
            html[matches[0].end():matches[0].end() + 16384].lstrip()
        )
    except (ValueError, RecursionError):
        return None
    if not isinstance(params, dict) or params.get("service") != service:
        return None
    reauth_type = params.get("reAuthType")
    multifactor = params.get("isMultifactor")
    user_id = params.get("reAuthUserId")
    sleep_account = params.get("isSleepAccount")
    if (type(reauth_type) not in (str, int) or str(reauth_type) != "3"
            or type(multifactor) not in (str, bool, int) or str(multifactor).lower() not in ("true", "1")
            or not isinstance(user_id, str) or not 1 <= len(user_id) <= 256
            or user_id != user_id.strip() or any(ord(char) < 32 or ord(char) == 127 for char in user_id)
            or (sleep_account is not None and (type(sleep_account) not in (str, int)
                                               or str(sleep_account) not in ("0", "1")))):
        return None
    return MfaChallenge(service=service, reauth_type="3", is_multifactor=str(multifactor).lower(),
                        user_id=user_id, is_sleep_account=None if sleep_account is None else str(sleep_account))


def _check_mfa_url(url: str, html: str = "", service: str = "") -> None:
    """仅按学校实际跳转路径判断，不依据可能隐藏在页面中的提示文字。"""
    try:
        parsed = urlsplit(url)
        is_mfa = (parsed.scheme == "https" and parsed.hostname == "ca.csu.edu.cn"
                  and parsed.path == "/authserver/reAuthCheck/reAuthLoginView.do"
                  and parsed.port in (None, 443) and parsed.username is None and parsed.password is None)
    except ValueError:
        return
    if is_mfa:
        log_event("checkin.mfa_required", host=parsed.hostname, path=parsed.path)
        raise CasMfaRequired(_parse_mfa_challenge(html, service))


def _service_from_login_url(login_url: str) -> str:
    values = parse_qs(urlsplit(login_url).query).get("service", [])
    return values[0] if len(values) == 1 else ""


def _validate_mfa_challenge(challenge: MfaChallenge) -> None:
    if not isinstance(challenge, MfaChallenge):
        raise MfaSessionExpired()
    params = {"service": challenge.service, "reAuthType": challenge.reauth_type,
              "isMultifactor": challenge.is_multifactor, "reAuthUserId": challenge.user_id,
              "isSleepAccount": challenge.is_sleep_account}
    if _parse_mfa_challenge("reAuthParams=" + json.dumps(params), challenge.service) != challenge:
        raise MfaSessionExpired()


def _post_mfa(session: requests.Session, url: str, data: dict) -> dict:
    try:
        response = session.post(
            url, data=data,
            headers={"user-agent": UA, "referer": MFA_URL, "origin": "https://ca.csu.edu.cn",
                     "X-Requested-With": "XMLHttpRequest"},
            timeout=MFA_TIMEOUT, allow_redirects=False,
        )
    except requests.RequestException:
        # requests 异常可带请求体，不能传播到日志或页面。
        raise UpstreamError("连接学校二次认证接口失败，请稍后重试") from None
    if response.status_code != 200:
        raise MfaSessionExpired()
    try:
        result = response.json()
    except (ValueError, RecursionError):
        raise MfaSessionExpired() from None
    if not isinstance(result, dict):
        raise MfaSessionExpired()
    # 只用上游内容做判断，绝不把其中的账号、手机号或其他原文返回给用户。
    status = result.get("code")
    message = result.get("msg", result.get("message", ""))
    if (isinstance(status, str) and status in {
            "reAuth_unauthorized", "reAuth_expired", "sessionExpired", "session_expired", "session_timeout",
        }) or (isinstance(message, str) and any(word in message.lower() for word in (
            "会话失效", "会话已失效", "会话过期", "会话已过期", "重新登录", "登录超时", "session expired",
        ))):
        raise MfaSessionExpired()
    return result


def send_mfa_sms(session: requests.Session, challenge: MfaChallenge) -> None:
    """只响应用户明确的发送操作；沿用取得挑战的同一 Session。"""
    _validate_mfa_challenge(challenge)
    result = _post_mfa(session, MFA_SMS_URL, {
        "userName": challenge.user_id, "authCodeTypeName": "reAuthDynamicCodeType",
    })
    if result.get("res") == "success":
        return
    if result.get("res") not in ("fail", "failed", "error"):
        raise MfaSessionExpired()
    raise UpstreamError("学校未确认短信发送成功，请稍后重试或检查学校绑定手机号")


def submit_mfa_code(session: requests.Session, challenge: MfaChallenge, code: str) -> None:
    """验证短信；成功后由调用方完成原 service 的 CAS 回调和业务状态检查。"""
    _validate_mfa_challenge(challenge)
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{4,8}", code.strip()):
        raise BadRequestError("请输入短信中的4至8位数字验证码", code="invalid_mfa_code")
    data = {"service": challenge.service, "reAuthType": "3", "isMultifactor": challenge.is_multifactor,
            "dynamicCode": code.strip(), "password": "", "uuid": "", "answer1": "", "answer2": "", "otpCode": ""}
    if challenge.is_sleep_account == "0":
        data["skipTmpReAuth"] = "false"
    result = _post_mfa(session, MFA_SUBMIT_URL, data)
    if result.get("code") == "reAuth_success":
        return
    if result.get("code") == "reAuth_failed":
        raise MfaCodeRejected()
    raise MfaSessionExpired()


def cas_login(session: requests.Session, username: str, password: str | None,
              service: str, timeout: int = 20,
              before_password_login: Callable[[], None] | None = None,
              before_password_submit: Callable[[], None] | None = None) -> str:
    """登录 CAS 并返回落地页。"""
    login_url = f"{CAS_BASE}/login?service={requests.utils.quote(service, safe='')}"

    first = session.get(login_url, headers={"user-agent": UA}, timeout=timeout)
    frozen = detect_ip_frozen(first.text)
    if frozen:
        raise frozen

    _check_mfa_url(first.url, first.text, service)
    if not _is_cas_host(first.url):
        return first.text

    if not input_value(first.text, "execution") or not input_value(first.text, "pwdEncryptSalt"):
        raise RuntimeError("未找到 CAS 登录表单（页面结构可能变了）")

    if password is None:
        raise SecretDecryptError("CAS 会话已失效，而本地保存的密码又无法解密，请在「编辑账号」里重新提交一次密码")

    if before_password_login:
        before_password_login()

    if _needs_captcha(session, username, timeout):
        return _login_with_captcha(session, login_url, username, password, timeout, before_password_submit)

    return _submit_login(session, login_url, first.text, username, password, "", timeout, before_password_submit)


def _needs_captcha(session: requests.Session, username: str, timeout: int) -> bool:
    """检查是否需要验证码。"""
    try:
        need = session.get(
            f"{CAS_BASE}/checkNeedCaptcha.htl",
            params={"username": username, "_": int(time.time() * 1000)},
            headers={"user-agent": UA},
            timeout=timeout,
        )
        return bool(need.ok and need.json().get("isNeed"))
    except (requests.RequestException, ValueError):
        return False


def _looks_like_image(data: bytes) -> bool:
    return any(data.startswith(magic) for magic in _IMAGE_MAGIC)


def _captcha_image(session: requests.Session, page_html: str, login_url: str,
                   timeout: int) -> tuple[bytes | None, str, str]:
    """读取验证码图片。"""
    src = None
    for tag in BeautifulSoup(page_html, "html.parser").find_all("img"):
        candidate = str(tag.get("src") or "")
        if "captcha" in candidate.lower():
            src = urljoin(login_url, candidate)
            break
    source = "page" if src else "fallback"
    url = src or f"{CAPTCHA_URL}?{int(time.time() * 1000)}"

    try:
        response = session.get(url, headers={"user-agent": UA, "referer": login_url}, timeout=timeout)
    except requests.RequestException as error:
        log_event("checkin.captcha_image_failed", source=source, url=url, error=str(error))
        return None, source, url

    if not response.ok or not _looks_like_image(response.content):
        log_event("checkin.captcha_image_failed", source=source, url=url,
                  status=response.status_code, bytes=len(response.content or b""))
        return None, source, url
    return response.content, source, url


def _keep_evidence(page_html: str, image: bytes | None) -> None:
    """保存验证码诊断材料。"""
    try:
        directory = cfg.DATA_DIR / "captcha-debug"
        directory.mkdir(parents=True, exist_ok=True)
        harden_dir(directory)
        page_file = directory / "last-login-page.html"
        page_file.write_text(page_html, encoding="utf-8")
        harden_file(page_file)
        if image:
            image_file = directory / "last-captcha.png"
            image_file.write_bytes(image)
            harden_file(image_file)
    except OSError as error:
        print(f"[cas] 现场证据保存失败（不影响登录）：{error}", flush=True)


def _login_with_captcha(session: requests.Session, login_url: str, username: str,
                        password: str, timeout: int, before_password_submit: Callable[[], None] | None) -> str:
    for attempt in range(1, MAX_CAPTCHA_ATTEMPTS + 1):
        page = session.get(login_url, headers={"user-agent": UA}, timeout=timeout)
        frozen = detect_ip_frozen(page.text)
        if frozen:
            raise frozen

        _check_mfa_url(page.url, page.text, _service_from_login_url(login_url))
        image, source, url = _captcha_image(session, page.text, login_url, timeout)
        _keep_evidence(page.text, image)
        code = ocr.solve(image) if image else None
        log_event("checkin.captcha_attempt", attempt=attempt, source=source, url=url,
                  bytes=len(image or b""), recognized=bool(code), recognized_length=len(code or ""))
        if not code:
            # 不提交无效识别结果
            raise RuntimeError(
                "CAS 要求输入验证码，但自动识别不可用（未安装 ddddocr 或识别失败），"
                "请先在浏览器登录一次后再试"
            )

        try:
            return _submit_login(session, login_url, page.text, username, password, code, timeout,
                                 before_password_submit)
        except _CaptchaRejected:
            continue

    raise RuntimeError(
        f"CAS 验证码连续 {MAX_CAPTCHA_ATTEMPTS} 次未通过，请先在浏览器登录一次后再试"
    )


def _submit_login(session: requests.Session, login_url: str, page_html: str, username: str,
                  password: str, captcha: str, timeout: int, before_password_submit: Callable[[], None] | None) -> str:
    execution = input_value(page_html, "execution")
    salt = input_value(page_html, "pwdEncryptSalt")
    if not execution or not salt:
        raise RuntimeError("未找到 CAS 登录表单（页面结构可能变了）")

    encrypted = encrypt_password(password, salt)
    if before_password_submit:
        before_password_submit()

    posted = session.post(
        login_url,
        data={
            "username": username,
            "password": encrypted,
            "captcha": captcha,
            "execution": execution,
            "_eventId": "submit",
            "cllt": "userNameLogin",
            "dllt": "generalLogin",
            "lt": "",
            # 延长 CASTGC 有效期
            "rememberMe": "true",
        },
        headers={"user-agent": UA, "content-type": "application/x-www-form-urlencoded"},
        timeout=timeout,
    )

    frozen_after = detect_ip_frozen(posted.text)
    if frozen_after:
        raise frozen_after

    _check_mfa_url(posted.url, posted.text, _service_from_login_url(login_url))
    tip = error_tip(posted.text)
    if tip:
        kind = classify_error(tip)
        if kind == "captcha":
            raise _CaptchaRejected(tip)
        if kind == "badCredentials":
            raise RuntimeError(
                "学号或密码有误。请先前往学校信息门户确认能够正常登录，"
                "再回到此页面添加账号"
            )
        if kind == "inactive":
            raise RuntimeError("账号未激活，请先在统一身份认证平台激活")
        if kind == "locked":
            raise RuntimeError("账号已被锁定，请联系学校")
        raise RuntimeError(f"CAS 登录失败：{tip}")

    if _is_cas_host(posted.url):
        parsed = urlsplit(posted.url)
        log_event("checkin.cas_incomplete", host=parsed.hostname, path=parsed.path[:120],
                  password_form=BeautifulSoup(posted.text, "html.parser").find("form", id="pwdFromId") is not None)
        raise RuntimeError("CAS 登录未完成，仍停留在学校认证页面；原因需进一步核实，请勿连续重试")

    return posted.text
