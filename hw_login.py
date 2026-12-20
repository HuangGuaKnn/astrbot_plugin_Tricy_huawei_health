# -*- coding: utf-8 -*-
"""华为运动健康 WebUI 登录会话（v0.4.1）。

默认仍使用 Cookie 模式；账号密码模式使用加密凭据启动无头路线 B，遇到
验证码时复用 WebUI 半自动流程。自动登录失败且显式开启兜底时才打开可见窗口。
账号密码和验证码不会进入日志或状态响应。

v0.4.1 修复（对应检测报告 P0-1 / P0-2 / P1-2 / P1-3 / P1-4 / P1-5 / P1-6 / P1-7 /
P1-10 / P2-8 / P2-9 / P2-10 / P2-16）：
    - ``_set_state`` 不再为「只换文案」重置 deadline（v0.4.0 会让 NEED_SMS 永不超时）；
    - 验证码：``filled``（只填框没点提交）不再当成已提交；宽限期 8s → 30s；
      支持 4~8 位与单输入框；
    - 新增密码错误分支（``bad_credentials``）与「页面脚本读不到不改状态」；
    - 信任页要求「对话框特征」（同时出现 信任 + 不信任/稍后再说），误判后自动重试一次；
    - ``Thread.start()`` 失败不再留下永久 LAUNCHING；
    - 会话清理不再无条件按 profile 路径清扫（v0.4.0 会杀掉下一个会话刚起的浏览器）；
    - 降级链排除列表补 ``browser``/``cookie``/``bad_credentials`` 等，且保留真实错误码；
    - ``manual=True`` 不再写失败冷却；
    - 额度语义改为「每天允许的失败次数」，成功会归还名额；
    - ``login_config.json`` 加钳制、坏文件备份、未来时间戳清理；
    - 调试端口由浏览器自己挑（``--remote-debugging-port=0``）。
"""

import datetime
import json
import math
import os
import queue
import re
import shutil
import subprocess
import threading
import time
import uuid
from contextlib import nullcontext

try:
    from .hw_auth import (
        HuaweiAuth,
        HuaweiAuthDeadline,
        HuaweiAuthError,
        TRAINING_CAMP_URL,
        browser_launch_args,
        clear_devtools_port_file,
        compute_expire_at,
        find_browser,
        normalize_cookie,
        read_devtools_port,
    )
    from .hw_client import parse_timezone
    from .hw_credentials import (
        CredentialsError,
        CredentialsCorruptError,
        CredentialsLockedError,
        CredentialsUnavailableError,
        harden_file_permissions,
    )
    from .hw_privacy import redact_error
except ImportError:
    from hw_auth import (
        HuaweiAuth,
        HuaweiAuthDeadline,
        HuaweiAuthError,
        TRAINING_CAMP_URL,
        browser_launch_args,
        clear_devtools_port_file,
        compute_expire_at,
        find_browser,
        normalize_cookie,
        read_devtools_port,
    )
    from hw_client import parse_timezone
    from hw_credentials import (
        CredentialsError,
        CredentialsCorruptError,
        CredentialsLockedError,
        CredentialsUnavailableError,
        harden_file_permissions,
    )
    from hw_privacy import redact_error


LOGIN_STATES = {
    "IDLE", "LAUNCHING", "NEED_CRED", "SUBMITTING", "NEED_SMS",
    "NEED_TRUST", "FINALIZING", "DONE", "FAILED",
}

STATE_DEADLINES = {
    "LAUNCHING": 90,
    "NEED_CRED": 300,
    "SUBMITTING": 90,
    "NEED_SMS": 300,
    "NEED_TRUST": 120,
    "FINALIZING": 90,
}

LOGIN_DEFAULTS = {
    # 语义（v0.4.1 起）：每天允许的**失败**次数。成功登录会归还名额。
    "daily_limit": 3,
    "session_timeout": 300,
    "allow_visible_fallback": False,
}
FAILURE_COOLDOWN = 6 * 60 * 60
#: 提交验证码后，若验证码页仍在超过该秒数，视为华为已重发新码，重新开放输入。
#: v0.4.0 是 8 秒，比华为正常校验耗时（10~20 秒）还短，正常提交会被误判成「码失效」。
SMS_RETRY_GRACE = 30.0
#: 点过「信任」但信任页仍在：超过该秒数重试一次，再失败就让用户手动选。
TRUST_RETRY_GRACE = 12.0
#: 会话总时长硬上限 = max(300, session_timeout * 该系数)。
#: 各状态的 deadline 会被重试续期，这个上限兜底，防止会话无限期挂着。
SESSION_HARD_CAP_FACTOR = 3

COLD_HOST_RECHECK = 2.0
COLD_NAVIGATION_BUDGET = 5.0
COLD_HOST_POLL_INTERVAL = 0.2
_TOKEN_SCRIPT = "sessionStorage.getItem('accessToken')"

# Keep the host check in the same document as the page action. Navigation can
# replace the CDP execution context between two separate evaluations.
_LOGIN_HOST_CHECK = (
    "const hostname=location.hostname;"
    # The page can replace RegExp.prototype.test and String.prototype methods.
    # A domain host in an HTTP(S) URL is already normalized to ASCII lowercase.
    "const suffix='.huawei.com';"
    "let allowed=hostname==='huawei.com';"
    "if(!allowed&&hostname.length>=suffix.length){"
    "allowed=true;for(let i=0;i<suffix.length;i++){"
    "if(hostname[hostname.length-suffix.length+i]!==suffix[i]){allowed=false;break;}}}"
    "if(!allowed)"
    "return {host:location.href==='about:blank'?'about:blank':'external'};"
    "const host=hostname==='health.cloud.huawei.com'||hostname==='id1.cloud.huawei.com'"
    "?hostname:'huawei.com';"
)

#: 走可见浏览器兜底没有意义的错误码（重开浏览器不可能解决）。
_FALLBACK_SKIP = (
    "credentials_missing", "credentials_unavailable", "credentials_corrupt",
    "credentials_locked", "cancelled", "unsupported", "browser", "cookie",
    "bad_credentials", "wronghost",
)

#: 不该写 6 小时失败冷却的错误码：这些都是「用户马上能自己修好」或「风控无关」的失败。
#: 写冷却会让提示自相矛盾（「请重新保存账号密码」→ 保存完 → 「冷却中，请稍后再试」）。
_COOLDOWN_SKIP = (
    "browser", "cookie", "bad_credentials", "wronghost", "cancelled", "unsupported",
    "credentials_missing", "credentials_unavailable", "credentials_corrupt",
    "credentials_locked", "credentials_page",
)

STATE_MESSAGES = {
    "IDLE": "尚未开始登录",
    "LAUNCHING": "正在启动可见浏览器…",
    "NEED_CRED": "浏览器已打开，请在窗口中完成华为账号登录",
    "SUBMITTING": "正在等待华为页面完成登录…",
    "NEED_SMS": "请在浏览器窗口中输入手机验证码",
    "NEED_TRUST": "请在浏览器窗口中选择是否信任此浏览器",
    "FINALIZING": "登录成功，正在保存会话…",
    "DONE": "登录成功，Cookie 已写入插件",
    "FAILED": "登录失败或已取消，请稍后重试",
}


class LoginFlowError(Exception):
    """内部流程错误；对外只暴露固定的脱敏文案。"""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class HuaweiLoginSession:
    """单个浏览器登录会话；自动模式与人工模式共用验证码/信任状态机。"""

    def __init__(self, manager, mode: str = "manual", manual: bool = False,
                 *, cold_start: bool = False):
        self.manager = manager
        self.plugin = manager.plugin
        self.mode = mode
        self.manual = bool(manual)
        self.auto_trust = bool(manager.auto_trust)
        self._auto_attempted = mode == "auto"
        self._cold_start = cold_start and self._auto_attempted and not self.manual
        self._navigation_started = 0.0
        self._navigation_deadline = None
        self._startup_elapsed = None
        self._first_host = "unavailable"
        self._final_host = "unavailable"
        self._recheck_elapsed = 0.0
        self._renavigation_elapsed = 0.0
        self._renavigation_started = None
        self._fallback_used = False
        self._headless = mode == "auto"
        self._session_timeout = max(60, int(getattr(manager, "session_timeout", 300)))
        self._lock = threading.RLock()
        self._cancel = threading.Event()
        self._wake = threading.Event()
        self._actions = queue.Queue()
        self._pending_action = ""
        self._sms_action_sent = False
        self._sms_action_at = 0.0
        self._trust_action_sent = False
        self._trust_action_at = 0.0
        self._trust_retries = 0
        self._trust_last_choice = ""
        self._credentials_submitted = False
        self._submitted_account = ""
        self._injected_cookie_identity = None
        #: 本次会话是否真的在闸门里记过一笔（manual=True 不记账，成功时也就不能归还）。
        self._attempt_recorded = False
        self._state = "IDLE"
        self._failure_code = ""
        self._message = STATE_MESSAGES["IDLE"]
        self._deadline = 0.0
        self._started_at = time.time()
        self._updated_at = time.time()
        self._thread = None
        self._proc = None
        self._ws = None
        self._auth = None
        self._auth_epoch = getattr(self.plugin, "_auth_epoch", 0)
        self._data_epoch = getattr(self.plugin, "_data_epoch", 0)
        # 一个会话一份 profile，避免换账号时自动复用上一账号的持久登录态。
        self._profile_dir = os.path.join(
            self.plugin.data_dir, "login_browser_" + uuid.uuid4().hex)

    # ---------- 生命周期 ----------

    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._set_state(
                "LAUNCHING",
                "正在启动无头自动登录浏览器…" if self.mode == "auto" else STATE_MESSAGES["LAUNCHING"],
                refresh=True,
            )
            self._started_at = time.time()
            self._thread = threading.Thread(
                target=self._run,
                name="huawei-health-login",
                daemon=True,
            )
        # 线程资源耗尽 / 解释器正在退出时 start() 会抛异常。v0.4.0 没有 try，
        # 状态会永久停在 LAUNCHING，且没有 finally 去执行 _cleanup()。
        try:
            self._thread.start()
        except Exception as exc:
            with self._lock:
                self._thread = None
                self._fail("launch")
            if self._auto_attempted and not self.manual:
                self._record_auto_failure()
            raise LoginFlowError("launch") from exc

    def cancel(self):
        # 和插件认证提交使用同一锁顺序：插件状态 → 会话状态。
        with getattr(self.plugin, "_state_lock", nullcontext()):
            with self._lock:
                self._cancel.set()
                self._wake.set()
                if self._state not in ("DONE", "FAILED"):
                    self._set_state("FAILED", "登录已取消", refresh=True)

    def is_running(self) -> bool:
        thread = self._thread
        return bool(thread and thread.is_alive())

    def snapshot(self) -> dict:
        with self._lock:
            left = max(0, int(self._deadline - time.time())) if self._deadline else 0
            state = self._state
            return {
                "state": state,
                "mode": self.mode,
                "auto_trust": self.auto_trust,
                "message": self._message,
                "deadline_left": left,
                "need": {
                    "account": state == "NEED_CRED",
                    "sms": state == "NEED_SMS",
                    "trust": state == "NEED_TRUST",
                },
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self._updated_at)),
            }

    def join(self, timeout: float = 5.0):
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=max(0.0, float(timeout)))

    @property
    def failure_code(self) -> str:
        with self._lock:
            return self._failure_code

    def _set_state(self, state: str, message: str = "", refresh: bool = None):
        """切换状态。

        **只在状态真的变化（或显式 refresh）时重置 deadline。**
        v0.4.0 无条件重置，于是「每秒轮询里反复调 _set_state」的分支会让
        ``_deadline`` 永远停在「现在 + 时长」，超时判定永远差 1 秒 ——
        NEED_SMS 可以无限期挂着，session_timeout 形同虚设。
        """
        # CDP 调用不可立即中断；晚到的响应不能复活已取消/结束的会话。
        if self._cancel.is_set():
            if state != "FAILED" or self._state in ("DONE", "FAILED"):
                return False
        if self._state in ("DONE", "FAILED") and state != self._state:
            return False
        if state not in LOGIN_STATES:
            state = "FAILED"
        previous = self._state
        changed = state != self._state
        self._state = state
        self._message = message or STATE_MESSAGES.get(state, STATE_MESSAGES["FAILED"])
        if changed or refresh:
            deadline = self._session_timeout if state == "NEED_SMS" else STATE_DEADLINES.get(state, 0)
            self._deadline = time.time() + deadline
        self._updated_at = time.time()
        if changed:
            # 成功路径也必须留痕：在此之前这里完全静默，登录成功后日志里看不出
            # 走过哪几步，排查只能靠文件时间戳猜。只在状态真变化时打，避免轮询刷屏。
            self._log("info", "状态 %s → %s：%s" % (previous, state, redact_error(self._message)))
        return True

    def _fail(self, code: str = "failed"):
        messages = {
            "browser": "找不到可用浏览器，请检查浏览器路径",
            "launch": "浏览器启动失败，请稍后重试",
            "timeout": "登录等待超时，请重新开始",
            "closed": "浏览器已关闭，登录未完成",
            "cdp_lost": "与浏览器的调试连接已断开，请重新开始登录",
            "cookie": "登录完成但未拿到有效会话，请重试",
            "unsupported": "登录模式不受支持",
            "credentials_page": "自动登录页未准备好，请稍后重试",
            "credentials_missing": "账号密码凭据不存在，请先在 WebUI 保存",
            "credentials_unavailable": "安全凭据存储不可用，请配置外部主密钥或检查系统加密服务",
            "credentials_corrupt": "凭据文件损坏或无法解密，请在 WebUI 重新保存账号密码",
            "credentials_locked": "凭据已锁定，请检查文件权限和原主密钥后重试",
            "bad_credentials": "账号或密码不正确，请在 WebUI 重新保存账号密码",
            "wronghost": "页面跳转到了非华为域名，已中止自动填表",
            "fallback": "自动登录失败，可见浏览器也未能启动，请改用 Cookie 导入",
            "cooldown": "自动登录失败冷却中，请稍后再试",
            "daily_limit": "今日自动登录失败次数已达上限，请稍后再试",
            "failed": STATE_MESSAGES["FAILED"],
        }
        message = messages.get(code, messages["failed"])
        with self._lock:
            if self._set_state("FAILED", message, refresh=True):
                self._failure_code = code
        try:
            self.plugin.logger.warning("[华为健康登录] " + message)
        except Exception:
            pass

    def _record_auto_failure(self, code: str = ""):
        if code in _COOLDOWN_SKIP:
            # 配置类/可自愈类失败不写冷却，否则用户改对了也还要等 6 小时。
            self._log("info", "失败码 %s 不写冷却（用户可自行修复）" % code)
            return
        try:
            with getattr(self.plugin, "_state_lock", nullcontext()):
                if (self._cancel.is_set() or
                        getattr(self.plugin, "_auth_epoch", 0) != self._auth_epoch):
                    return
                self.manager.record_auto_failure()
        except Exception:
            # A failed config write must not hide the safe FAILED state or
            # leave the login worker with an uncaught exception.
            pass

    def _run(self):
        try:
            if self.mode == "auto":
                token = self._begin_auto_login()
                if self._cancel.is_set():
                    return
                if token:
                    self._finish(token)
                    return
                with self._lock:
                    self._set_state("SUBMITTING", refresh=True)
            else:
                self._launch()
                if self._cancel.is_set():
                    return
                with self._lock:
                    self._set_state("NEED_CRED", refresh=True)
            self._wait_for_completion()
        except LoginFlowError as exc:
            if not self._cancel.is_set():
                if not self._try_visible_fallback(exc.code):
                    self._fail(exc.code)
                    if self._auto_attempted and not self.manual:
                        self._record_auto_failure(exc.code)
        except Exception:
            if not self._cancel.is_set():
                if not self._try_visible_fallback("failed"):
                    self._fail("failed")
                    if self._auto_attempted and not self.manual:
                        self._record_auto_failure("failed")
        finally:
            self._cleanup()

    def _begin_auto_login(self):
        self._navigation_started = time.monotonic()
        outcome = "ready"
        try:
            try:
                return self._auto_token_after_navigation(self._launch())
            except LoginFlowError as exc:
                if exc.code != "navigation_pending":
                    raise
                return self._renavigate_cold_start()
        except LoginFlowError as exc:
            outcome = exc.code
            raise
        except Exception:
            outcome = "failed"
            raise
        finally:
            if self._cold_start:
                self._log_cold_navigation(outcome)

    def _auto_token_after_navigation(self, ready):
        self._ensure_active()
        ready = ready or {}
        if ready.get("token") or ready.get("await_token"):
            self._end_renavigation()
            return ready.get("token", "")
        # Keep a token observed during navigation: another read may land in a
        # transient document while the SPA redirects to its dashboard.
        token = self._read_access_token()
        return token or self._auto_submit_credentials()

    def _renavigate_cold_start(self):
        self._ensure_active()
        started = time.monotonic()
        self._renavigation_started = started
        self._navigation_deadline = started + COLD_NAVIGATION_BUDGET - self._recheck_elapsed
        try:
            self._auth._call(self._ws, "Page.navigate", {"url": TRAINING_CAMP_URL},
                             deadline=self._navigation_deadline)
            self._ensure_navigation_budget(self._navigation_deadline)
            return self._auto_token_after_navigation(self._wait_login_ready(require_form=True))
        except HuaweiAuthError as exc:
            if self._navigation_deadline is None:
                raise
            raise LoginFlowError("wronghost") from exc
        except LoginFlowError as exc:
            if self._navigation_deadline is not None and exc.code == "credentials_page":
                raise LoginFlowError("wronghost") from exc
            raise
        finally:
            self._end_renavigation()

    def _end_renavigation(self):
        if self._navigation_deadline is not None:
            self._renavigation_elapsed = time.monotonic() - self._renavigation_started
            self._navigation_deadline = None

    def _log_cold_navigation(self, outcome):
        startup = self._startup_elapsed
        if startup is None:
            startup = time.monotonic() - self._navigation_started
        self._log("info", (
            "cold_navigation startup_ms=%.0f first_host=%s recheck_ms=%.0f "
            "renavigated=%s renavigate_ms=%.0f final_host=%s total_extra_ms=%.0f outcome=%s"
        ) % (startup * 1000, self._first_host, self._recheck_elapsed * 1000,
             "yes" if self._renavigation_started is not None else "no", self._renavigation_elapsed * 1000,
             self._final_host, (self._recheck_elapsed + self._renavigation_elapsed) * 1000,
             outcome))

    def _launch(self):
        self._ensure_active()
        browser_path = find_browser((self.plugin.config.get("browser_path") or "").strip())
        if not browser_path:
            raise LoginFlowError("browser")
        os.makedirs(self._profile_dir, exist_ok=True)
        self._auth = HuaweiAuth(
            cookie_file=self.plugin.cookie_file,
            profile_dir=self._profile_dir,
            browser_path=browser_path,
            headless=self._headless,
            page_timeout=self.plugin.config.get("page_timeout", 90),
            logger=self.plugin.logger,
        )
        # 启动前清掉上一轮遗留的浏览器：此刻任何占用该 profile 的进程都是孤儿
        # （manager 保证同一时刻只有一个会话）。
        self._auth._cleanup_orphan_browsers()
        clear_devtools_port_file(self._profile_dir)
        args = browser_launch_args(browser_path, self._profile_dir, self._headless, port=0)
        kwargs = {
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        }
        if os.name != "nt":
            kwargs["start_new_session"] = True
        try:
            self._proc = subprocess.Popen(args, **kwargs)
            port = read_devtools_port(
                self._profile_dir,
                timeout=min(90, max(1, self._auth.page_timeout)),
                cancel=self._cancel,
            )
            if self._cancel.is_set():
                raise LoginFlowError("cancelled")
            if not port:
                raise LoginFlowError("launch")
            self._ws = self._auth._attach(port)
            self._auth._call(self._ws, "Network.enable")
            self._auth._call(self._ws, "Page.enable")
            self._auth._call(self._ws, "Runtime.enable")
            self._inject_saved_cookies()
            self._ensure_active()
            self._auth._call(self._ws, "Page.navigate", {"url": TRAINING_CAMP_URL})
            if self._headless:
                return self._wait_login_ready()
            else:
                try:
                    self._auth._js(self._ws, self._login_click_script())
                except HuaweiAuthError:
                    raise
                except Exception:
                    pass
        except Exception as exc:
            # The cold-start retry owns this browser. A confirmed foreign host
            # is reported before ordinary teardown, which may take longer.
            if isinstance(exc, LoginFlowError) and exc.code in ("navigation_pending", "wronghost"):
                raise
            self._close_browser()
            if isinstance(exc, LoginFlowError):
                raise
            raise LoginFlowError("launch") from exc

    def _ensure_active(self):
        with getattr(self.plugin, "_state_lock", nullcontext()):
            with self._lock:
                if (self._cancel.is_set() or
                        getattr(self.plugin, "_auth_epoch", 0) != self._auth_epoch):
                    raise LoginFlowError("cancelled")

    def _inject_saved_cookies(self):
        """Carry trusted-device cookies only into the current account's auto login.

        Credential replacement clears the cookie file in the plugin's auth
        transaction. Manual login intentionally starts without imported cookies.
        """
        if self.mode != "auto":
            return
        with getattr(self.plugin, "_state_lock", nullcontext()):
            self._ensure_active()
            try:
                cookies = self._auth.load_cookies()
            except HuaweiAuthError:
                # A broken/old cookie file must not prevent fresh password login.
                cookies = []
        if cookies:
            self._ensure_active()
            self._auth._call(self._ws, "Network.setCookies", {"cookies": cookies})
            self._ensure_active()
            source = getattr(self.plugin, "_cookie_owner_source", None)
            if callable(source):
                self._injected_cookie_identity = source(cookies)

    @staticmethod
    def _guarded_page_script(expr):
        return "(()=>{" + _LOGIN_HOST_CHECK + "return {host,value:(" + expr + ")};})()"

    def _observe_auto_page(self, expr, deadline=None):
        self._ensure_active()
        self._ensure_navigation_budget(deadline)
        script = self._guarded_page_script(expr)
        kwargs = {} if deadline is None else {"deadline": deadline}
        try:
            result = self._auth._js(self._ws, script, **kwargs)
        except HuaweiAuthError as exc:
            # A redirect may destroy a context between commands. An absent
            # context has no authority to supply a token or receive a form.
            if "execution context was destroyed" not in str(exc).lower():
                raise
            result = None
        self._ensure_active()
        self._ensure_navigation_budget(deadline)
        host = result.get("host") if isinstance(result, dict) else None
        if host not in ("about:blank", "external", "huawei.com",
                        "health.cloud.huawei.com", "id1.cloud.huawei.com"):
            return "unavailable", None
        if self._startup_elapsed is None:
            self._first_host = host
            self._startup_elapsed = time.monotonic() - self._navigation_started
        self._final_host = host
        if host == "external":
            raise LoginFlowError("wronghost")
        return host, result.get("value")

    def _await_auto_page(self, expr, deadline):
        while time.monotonic() < deadline:
            # Only probe the hostname on the blank page. Keep the guard on the
            # action too because navigation could replace the page meanwhile.
            host, _ = self._observe_auto_page("null", deadline)
            if host not in ("about:blank", "unavailable"):
                host, result = self._observe_auto_page(expr, deadline)
                if host not in ("about:blank", "unavailable"):
                    return result
            self._navigation_wait(COLD_HOST_POLL_INTERVAL, deadline)
            self._ensure_active()
        raise HuaweiAuthDeadline("CDP 导航等待超时")

    @staticmethod
    def _ensure_navigation_budget(deadline):
        if deadline is not None and time.monotonic() >= deadline:
            raise HuaweiAuthDeadline("CDP 导航等待超时")

    def _auto_page_js(self, expr):
        deadline = self._navigation_deadline
        self._ensure_navigation_budget(deadline)
        host, result = self._observe_auto_page(expr, deadline)
        if host != "about:blank" and (host != "unavailable" or deadline is None):
            return result
        if deadline is not None:
            return self._await_auto_page(expr, deadline)
        if not self._cold_start or self._renavigation_started is not None:
            raise LoginFlowError("wronghost")
        started = time.monotonic()
        deadline = started + COLD_HOST_RECHECK - self._recheck_elapsed
        try:
            return self._await_auto_page(expr, deadline)
        except HuaweiAuthDeadline as exc:
            raise LoginFlowError("navigation_pending") from exc
        finally:
            self._recheck_elapsed += time.monotonic() - started

    def _navigation_wait(self, seconds, deadline):
        self._cancel.wait(max(0.0, min(seconds, deadline - time.monotonic())))

    def _read_access_token(self):
        token = self._auto_page_js(_TOKEN_SCRIPT)
        return token.strip() if isinstance(token, str) else ""

    def _wait_login_ready(self, *, require_form=False):
        """Distinguish a token, a pending authenticated page, and a login form.

        A valid Cookie session can bypass the login button entirely. A direct
        redirect to the account form is also ready; neither requires that button.
        """
        deadline = time.monotonic() + min(40, max(1, self._auth.page_timeout))
        if self._navigation_deadline is not None:
            deadline = min(deadline, self._navigation_deadline)
        clicked = False
        while time.monotonic() < deadline:
            self._ensure_active()
            try:
                token = self._read_access_token()
                if token:
                    return {"token": token}
                result = self._auto_page_js(self._login_click_script(click=not clicked))
                self._ensure_active()
                if isinstance(result, dict):
                    token = result.get("token")
                    if isinstance(token, str) and token.strip():
                        return {"token": token.strip()}
                    if result.get("await_token") is True:
                        return {"await_token": True}
                if result == "credentials" or (result == "clicked" and not require_form):
                    return {}
                clicked = clicked or result == "clicked"
            except LoginFlowError:
                raise
            except HuaweiAuthError:
                raise
            except Exception:
                pass
            self._navigation_wait(0.5, deadline)
        self._ensure_active()
        raise LoginFlowError("credentials_page")

    # ---------- 页面脚本 ----------

    @staticmethod
    def _existing_login_script() -> str:
        # UserLoginView may restore cookies through authInfo and navigate directly
        # to the dashboard. The user menu uses v-show, so hidden nodes are not
        # evidence of an authenticated page. Even a visible menu only starts a
        # bounded token wait; _finish still requires an actual accessToken.
        return (
            "const token=sessionStorage.getItem('accessToken');"
            "if(token&&token.trim())return {token:token.trim()};"
            "const menu=document.querySelector('div.custom-select-container');"
            "if(menu&&visible(menu)&&menu.querySelector('li.custom-option.text-orange'))"
            "return {await_token:true};"
        )

    @staticmethod
    def _credential_fill_script(account: str, password: str) -> str:
        account_json = json.dumps(account, ensure_ascii=False)
        password_json = json.dumps(password, ensure_ascii=False)
        return (
            "(()=>{"
            # 只把密码交给 huawei.com：v0.4.0 没有任何域名校验，页面被替换时会照填。
            "const host=location.hostname;"
            "if(!/(^|\\.)huawei\\.com$/i.test(host))return 'wronghost';"
            "const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
            "return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden';};"
            + HuaweiLoginSession._existing_login_script() +
            "const user=%s,pwd=%s;"
            "const set=(sel,val)=>{const e=document.querySelector(sel);if(!e||!visible(e))return false;"
            "const d=Object.getOwnPropertyDescriptor(e.constructor.prototype,'value');"
            "if(!d||!d.set)return false;d.set.call(e,val);e.dispatchEvent(new Event('input',{bubbles:true}));"
            "e.dispatchEvent(new Event('change',{bubbles:true}));return true;};"
            "const u=set('input.userAccount',user),p=set('input.hwid-input-pwd',pwd);"
            "if(!u||!p)return 'missing';"
            "const b=document.querySelector('div.hwid-login-btn,button.hwid-login-btn');"
            "if(!b||!visible(b))return 'waiting';"
            "if(/\\bhwid-disabled\\b/.test(String(b.className||'')))return 'disabled';"
            "b.click();return 'submitted';})()"
        ) % (account_json, password_json)

    def _auto_submit_credentials(self):
        token = self._read_access_token()
        # Retry navigation is complete once the guarded readiness checks have
        # found a usable page. Credential decryption and form I/O are unchanged.
        self._end_renavigation()
        if token:
            return token
        store = getattr(self.plugin, "credentials", None)
        if store is None or not store.available:
            raise LoginFlowError("credentials_unavailable")
        try:
            values = store.load()
        except CredentialsUnavailableError:
            raise LoginFlowError("credentials_unavailable")
        except CredentialsLockedError:
            raise LoginFlowError("credentials_locked")
        except CredentialsCorruptError:
            raise LoginFlowError("credentials_corrupt")
        except CredentialsError:
            raise LoginFlowError("credentials_missing")
        account = values.get("account", "")
        password = values.get("password", "")
        deadline = time.monotonic() + min(45, max(1, self._auth.page_timeout))
        if self._navigation_deadline is not None:
            deadline = min(deadline, self._navigation_deadline)
        try:
            while time.monotonic() < deadline:
                token = self._read_access_token()
                if token:
                    return token
                result = self._auto_page_js(self._credential_fill_script(account, password))
                self._ensure_active()
                if isinstance(result, dict):
                    token = result.get("token")
                    if isinstance(token, str) and token.strip():
                        return token.strip()
                    if result.get("await_token") is True:
                        return ""
                if result == "submitted":
                    self._credentials_submitted = True
                    self._submitted_account = account.strip()
                    return ""
                if result == "wronghost":
                    raise LoginFlowError("wronghost")
                self._navigation_wait(0.5, deadline)
        except (LoginFlowError, HuaweiAuthDeadline):
            raise
        except Exception as exc:
            raise LoginFlowError("credentials_page") from exc
        finally:
            account = None
            password = None
            values = None
        self._ensure_active()
        raise LoginFlowError("credentials_page")

    def _try_visible_fallback(self, code: str) -> bool:
        if (self._cancel.is_set() or not self._auto_attempted or self._fallback_used or
                not self.manager.allow_visible_fallback or
                code in _FALLBACK_SKIP):
            return False
        self._fallback_used = True
        original = code
        try:
            self._close_browser(sweep_profile=self._sweep_allowed())
            self.mode = "manual"
            self._headless = False
            self._submitted_account = ""
            self._injected_cookie_identity = None
            # 兜底是「重新开始一次登录」，别让自动阶段耗掉的时间吃掉可见窗口的预算。
            self._started_at = time.time()
            with self._lock:
                self._set_state("LAUNCHING", "自动登录未完成，正在打开可见浏览器…", refresh=True)
            self._launch()
            if self._cancel.is_set():
                return True
            with self._lock:
                self._set_state("NEED_CRED", refresh=True)
            self._wait_for_completion()
        except LoginFlowError as exc:
            if not self._cancel.is_set():
                # 保留真实错误码（v0.4.0 一律覆盖成 fallback，把「没装浏览器」说成
                # 「可见浏览器也未能启动」）。
                self._fail(exc.code if exc.code != "cancelled" else original)
                if self._auto_attempted and not self.manual:
                    self._record_auto_failure(exc.code)
        except Exception:
            if not self._cancel.is_set():
                self._fail(original)
                if self._auto_attempted and not self.manual:
                    self._record_auto_failure(original)
        return True

    @staticmethod
    def _login_click_script(*, click=True) -> str:
        return (
            "(()=>{const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
            "return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden';};"
            + HuaweiLoginSession._existing_login_script() +
            "const u=document.querySelector('input.userAccount'),"
            "p=document.querySelector('input.hwid-input-pwd');"
            "if(u&&p&&visible(u)&&visible(p))return 'credentials';"
            + ("const b=document.querySelector('button.login-button');"
               "if(b&&visible(b)){b.click();return 'clicked';}" if click else "") +
            "return 'notfound';})()"
        )

    def _wait_for_completion(self):
        hard_deadline = self._started_at + max(300, self._session_timeout * SESSION_HARD_CAP_FACTOR)
        while not self._cancel.is_set():
            self._process_action()
            with self._lock:
                deadline = self._deadline
            now = time.time()
            if (deadline and now >= deadline) or now >= hard_deadline:
                raise LoginFlowError("timeout")
            try:
                if self._headless:
                    host, token = self._observe_auto_page(_TOKEN_SCRIPT)
                    if host in ("about:blank", "unavailable"):
                        self._cancel.wait(COLD_HOST_POLL_INTERVAL)
                        continue
                else:
                    token = self._auth._js(self._ws, _TOKEN_SCRIPT)
            except LoginFlowError:
                raise
            except HuaweiAuthError:
                # CDP 已断：立刻退出，别空等（v0.4.0 会在这里空转 90 秒）。
                if self._proc is not None and self._proc.poll() is not None:
                    raise LoginFlowError("closed")
                raise LoginFlowError("cdp_lost")
            except Exception:
                token = None
            if token:
                self._finish(token)
                return
            self._update_page_state()
            self._wake.wait(1)
            self._wake.clear()

    # ---------- 交互 ----------

    def submit_sms(self, code: str) -> dict:
        code = re.sub(r"\s+", "", str(code or ""))
        # 华为目前是 6 位，但改成 4/8 位时不该整个流程都进不去。
        if not re.fullmatch(r"\d{4,8}", code):
            raise LoginFlowError("sms_invalid")
        with self._lock:
            if self._state != "NEED_SMS":
                raise LoginFlowError("sms_unavailable")
        if not self._enqueue_action("sms", code):
            raise LoginFlowError("sms_busy")
        return self.snapshot()

    def submit_trust(self, choice: str) -> dict:
        choice = str(choice or "").strip().lower()
        if choice not in ("true", "false", "later"):
            raise LoginFlowError("trust_invalid")
        with self._lock:
            if self._state != "NEED_TRUST":
                raise LoginFlowError("trust_unavailable")
        if not self._enqueue_action("trust", choice):
            raise LoginFlowError("trust_busy")
        return self.snapshot()

    def _enqueue_action(self, kind: str, payload: str) -> bool:
        with self._lock:
            if self._cancel.is_set() or self._state in ("DONE", "FAILED") or self._pending_action:
                return False
            self._pending_action = kind
            self._actions.put((kind, payload))
            self._wake.set()
            return True

    def _process_action(self):
        if self._cancel.is_set():
            return
        try:
            kind, payload = self._actions.get_nowait()
        except queue.Empty:
            return
        with self._lock:
            self._pending_action = ""
        try:
            if kind == "sms":
                result = self._auth._js(self._ws, self._sms_submit_script(payload))
            elif kind == "trust":
                result = self._auth._js(self._ws, self._trust_submit_script(payload))
            else:
                return
        except Exception:
            result = "error"
        if kind == "sms":
            if result == "submitted":
                self._sms_action_sent = True
                self._sms_action_at = time.time()
                with self._lock:
                    self._set_state("SUBMITTING")
            elif result == "length_mismatch":
                self._sms_action_sent = False
                self._sms_action_at = 0.0
                with self._lock:
                    self._set_state(
                        "NEED_SMS",
                        "验证码输入框的数量和码长对不上，请在浏览器窗口中手动输入",
                    )
            else:
                # v0.4.0 把 'filled'（只把框填满、没找到提交按钮）也当成已提交，
                # 于是码一次都没发出去，8 秒后还告诉用户「可能已失效」。
                self._sms_action_sent = False
                self._sms_action_at = 0.0
                with self._lock:
                    self._set_state(
                        "NEED_SMS",
                        "验证码已填入，但没有找到提交按钮，请在浏览器窗口中手动确认",
                    )
        elif kind == "trust":
            if result != "clicked":
                self._trust_action_sent = False
                with self._lock:
                    self._set_state("NEED_TRUST", "信任选择窗口已变化，请重新选择")
            else:
                self._trust_action_sent = True
                self._trust_action_at = time.time()
                self._trust_last_choice = payload
                # 用户手动选过一次之后，重置重试计数，别再直接打回 NEED_TRUST。
                self._trust_retries = 0
                with self._lock:
                    self._set_state("SUBMITTING")

    def _update_page_state(self):
        try:
            raw = self._auth._js(self._ws, self._page_state_script())
            info = json.loads(raw) if isinstance(raw, str) else {}
            if not isinstance(info, dict):
                info = {}
        except HuaweiAuthError:
            raise
        except Exception:
            info = {}
        if not info:
            # 页面脚本读不到（正在跳转 / 已改版）：**不要改状态**。
            # v0.4.0 会把它当成「页面没有验证码框」，把 NEED_SMS 翻成 SUBMITTING，
            # 前端于是把验证码输入框置灰，90 秒后报「登录等待超时」。
            self._log("warning", "页面状态脚本无返回（可能正在跳转或页面已改版），保留状态 %s" % self._state)
            return
        with self._lock:
            current = self._state
            if (info.get("pwd_error") and self._credentials_submitted
                    and not info.get("sms") and not info.get("trust")):
                # v0.4.0 完全没有这个分支：密码错误只能空等 90 秒报「登录等待超时」。
                raise LoginFlowError("bad_credentials")
            if info.get("sms"):
                if info.get("sms_error"):
                    self._sms_action_sent = False
                    self._sms_action_at = 0.0
                    self._set_state("NEED_SMS", "验证码校验失败，请重新输入")
                elif current != "NEED_SMS" and not self._sms_action_sent:
                    self._set_state("NEED_SMS")
                elif (self._sms_action_sent and self._sms_action_at
                      and time.time() - self._sms_action_at >= SMS_RETRY_GRACE):
                    # 提交后验证码页仍在：华为多半已重发新码，重新开放输入。
                    self._sms_action_sent = False
                    self._sms_action_at = 0.0
                    self._set_state("NEED_SMS", "验证码可能已失效，请重新输入")
            elif info.get("trust"):
                if current == "NEED_TRUST":
                    return
                if self._trust_action_sent:
                    # 点过「信任」但信任页还在：重试一次，再不行就让用户手动选。
                    if time.time() - self._trust_action_at >= TRUST_RETRY_GRACE:
                        self._trust_action_sent = False
                        self._trust_retries += 1
                        if self._trust_retries > 1:
                            self._set_state(
                                "NEED_TRUST", "信任选择未生效，请在浏览器窗口中手动选择")
                        elif not self._pending_action:
                            self._pending_action = "trust"
                            # 重试沿用用户上一次的选择（没有就按 auto_trust）
                            self._actions.put(("trust", self._trust_last_choice or (
                                "true" if self.auto_trust else "false")))
                            self._wake.set()
                    return
                if self.auto_trust:
                    if not self._pending_action:
                        self._pending_action = "trust"
                        self._actions.put(("trust", "true"))
                        self._set_state("SUBMITTING")
                        self._wake.set()
                else:
                    self._set_state("NEED_TRUST")
            elif current in ("NEED_SMS", "NEED_TRUST"):
                self._set_state("SUBMITTING")

    # ---------- 页面脚本（选择器集中在这里，改版时只需改这一段） ----------

    @staticmethod
    def _page_state_script() -> str:
        return (
            "(()=>{const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
            "return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden';};"
            "const tels=[...document.querySelectorAll('input[type=tel],input[inputmode=numeric]')]"
            ".filter(visible);"
            # v0.4.0 硬编码「>=6 个 input[type=tel]」；改成单输入框/4~8 位就永远识别不到。
            "const sms=tels.length>=6||(tels.length>=1&&tels.some(e=>{"
            "const m=parseInt(e.getAttribute('maxlength')||'0',10);return m>=4&&m<=8;}));"
            "const btns=[...document.querySelectorAll("
            "'span.hwid-vertical-align,button,[role=button],a')]"
            ".filter(visible).map(e=>(e.innerText||e.textContent||'').trim()).filter(Boolean);"
            "const body=(document.body&&document.body.innerText)||'';"
            "const trustText=btns.some(t=>/^(信任|信任此浏览器|信任该浏览器|信任此设备)$/.test(t));"
            "const trustOther=btns.some(t=>/^(不信任|稍后再说|以后再说)$/.test(t));"
            "const trustDialog=/是否信任此浏览器|是否信任此设备/.test(body);"
            # 要求「对话框特征」：只有 信任 文案、没有 不信任/稍后再说 的，是登录页上的
            # 复选框标签，不是信任对话框（v0.4.0 会误点，然后本会话内信任处理永久失效）。
            "const trust=trustText&&(trustOther||trustDialog);"
            "const sms_error=sms&&/(验证码|校验码).{0,10}(错误|不正确|失败|失效|过期|无效)/.test(body);"
            "const pwd_error=/(帐号或密码错误|账号或密码错误|密码不正确|帐号不存在|账号不存在|"
            "帐号或密码有误|账号或密码有误)/.test(body);"
            "return JSON.stringify({sms,trust,sms_error,pwd_error});})()"
        )

    @staticmethod
    def _sms_submit_script(code: str) -> str:
        code_json = json.dumps(code, ensure_ascii=False)
        return (
            "(()=>{const code=%s;const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
            "return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden';};"
            "const els=[...document.querySelectorAll('input[type=tel],input[inputmode=numeric]')]"
            ".filter(visible);"
            "if(!els.length)return 'missing';"
            "const put=(e,v)=>{const d=Object.getOwnPropertyDescriptor(e.constructor.prototype,'value');"
            "if(!d||!d.set)return false;d.set.call(e,v);"
            "e.dispatchEvent(new Event('input',{bubbles:true}));"
            "e.dispatchEvent(new Event('change',{bubbles:true}));return true;};"
            "const n=els.length;"
            "if(n===1){if(!put(els[0],code))return 'setter';}"
            # 逐框填必须「框数 == 码长」：v0.4.1 第一版写死 6 个框，8 位码会被截成 6 位。
            "else if(n>=2){if(n!==code.length)return 'length_mismatch';"
            "for(let i=0;i<n;i++){if(!put(els[i],code[i]))return 'setter';}}"
            "else{return 'missing';}"
            "const btns=[...document.querySelectorAll("
            "'span.hwid-vertical-align,button,[role=button],div.hwid-login-btn,a')].filter(visible);"
            "const btn=btns.find(e=>/^(确定|确认|提交|下一步|验证|登录)$/.test("
            "(e.innerText||e.textContent||'').trim()));"
            "if(btn){btn.click();return 'submitted';}"
            "const form=els[0].closest('form');"
            "if(form){if(form.requestSubmit){form.requestSubmit();}else{form.submit();}return 'submitted';}"
            "return 'filled';})()"
        ) % code_json

    @staticmethod
    def _trust_submit_script(choice: str) -> str:
        pattern = {
            "true": "^(?:信任此浏览器|信任该浏览器|信任此设备|信任)$",
            "false": "^(?:不信任)$",
            "later": "^(?:稍后再说|以后再说)$",
        }[choice]
        return (
            "(()=>{const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
            "return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden';};"
            "const els=[...document.querySelectorAll("
            "'span.hwid-vertical-align,button,[role=button],div.hwid-login-btn,a')].filter(visible);"
            "const btn=els.find(e=>/(%s)/.test((e.innerText||e.textContent||'').trim()));"
            "if(btn){btn.click();return 'clicked';}return 'missing';})()"
        ) % pattern

    # ---------- 收尾 ----------

    def _finish(self, token: str):
        with self._lock:
            if not self._set_state("FINALIZING", refresh=True):
                raise LoginFlowError("cancelled")
        try:
            result = self._auth._call(self._ws, "Network.getAllCookies")
            cookies = result.get("result", {}).get("cookies", [])
            cookies = [normalize_cookie(c) for c in cookies if isinstance(c, dict) and c.get("name")]
            if not cookies:
                raise LoginFlowError("cookie")
            expire = self._auth._js(self._ws, "sessionStorage.getItem('expireTime')")
            try:
                self._auth.token_expire_at = float(expire) / (1000 if float(expire) > 10**11 else 1)
            except (TypeError, ValueError):
                self._auth.token_expire_at = time.time() + 3000
            ttl = self.plugin.config.get("token_ttl", 3000)
            expire_at = compute_expire_at(self._auth.token_expire_at, ttl)
            commit = getattr(self.plugin, "_commit_login_result", None)
            if callable(commit):
                if not commit(self, cookies, token, expire_at):
                    raise LoginFlowError("cancelled")
            else:
                # 兼容独立集成和测试桩。生产插件在统一的认证事务中完成这些写入。
                with getattr(self.plugin, "_state_lock", nullcontext()):
                    with self._lock:
                        if (self._cancel.is_set() or
                                getattr(self.plugin, "_auth_epoch", 0) != self._auth_epoch):
                            raise LoginFlowError("cancelled")
                        if not self._auth.save_cookies(cookies):
                            raise LoginFlowError("cookie")
                        self.plugin._clear_health_cache()
                        self.plugin.store.set("token", {
                            "token": token,
                            "expire_at": expire_at,
                            "obtained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                        })
        except LoginFlowError:
            raise
        except Exception as exc:
            raise LoginFlowError("cookie") from exc
        with self._lock:
            if not self._set_state("DONE", refresh=True):
                return
        if self._auto_attempted:
            try:
                # 只归还自己那一格：manual=True 的会话不记账，成功后也不该 pop 别人的。
                self.manager.record_auto_success(return_quota=self._attempt_recorded)
            except Exception:
                pass

    def _sweep_allowed(self) -> bool:
        """Each session owns a unique profile, including after it is replaced."""
        return True

    def _close_browser(self, sweep_profile: bool = None):
        auth, ws, proc = self._auth, self._ws, self._proc
        stopped = proc is None
        if sweep_profile is None:
            sweep_profile = self._sweep_allowed()
        self._auth = None
        self._ws = None
        self._proc = None
        try:
            if ws is not None and auth is not None:
                try:
                    auth._call(ws, "Browser.close", timeout=5)
                except Exception:
                    pass
                try:
                    ws.close()
                except Exception:
                    pass
        finally:
            if auth is not None:
                try:
                    stopped = auth._stop_process(proc, sweep_profile=sweep_profile) is True
                except TypeError:
                    # 兼容旧签名（没有 sweep_profile 参数）
                    try:
                        auth._stop_process(proc)
                    except Exception:
                        pass
                except Exception:
                    try:
                        auth._cleanup_orphan_browsers()
                    except Exception:
                        pass
            if stopped:
                # Only this session's generated child directory is eligible for removal.
                parent = os.path.realpath(self.plugin.data_dir)
                profile = os.path.realpath(self._profile_dir)
                if (os.path.dirname(profile) == parent and
                        os.path.basename(profile).startswith("login_browser_")):
                    try:
                        shutil.rmtree(profile)
                    except (FileNotFoundError, OSError):
                        pass

    def _cleanup(self):
        # 取消或结束时丢弃尚未发送的验证码/信任选项，避免会话对象继续持有敏感输入。
        try:
            while True:
                self._actions.get_nowait()
        except queue.Empty:
            pass
        with self._lock:
            self._pending_action = ""
        # 只清理本会话独立的 profile；旧会话不会触碰新会话的浏览器。
        self._close_browser(sweep_profile=self._sweep_allowed())

    def _log(self, level: str, msg: str):
        try:
            getattr(self.plugin.logger, level, self.plugin.logger.info)("[华为健康登录] " + msg)
        except Exception:
            pass


class HuaweiLoginManager:
    """插件级单会话管理器，重复 start 不会另开浏览器。"""

    def __init__(self, plugin):
        self.plugin = plugin
        self._lock = threading.RLock()
        self._session = None
        self.login_config_path = os.path.join(plugin.data_dir, "login_config.json")
        self.login_mode = "cookie"
        self.auto_trust = True
        self.prefer_auto = True
        self.daily_limit = LOGIN_DEFAULTS["daily_limit"]
        self.session_timeout = LOGIN_DEFAULTS["session_timeout"]
        self.allow_visible_fallback = LOGIN_DEFAULTS["allow_visible_fallback"]
        self._attempts = []
        self._started_background_auto = False
        self.failure_cooldown_until = 0.0
        self._load_login_config()

    # ---------- 持久化 ----------

    def _backup_bad_config(self, reason: str):
        if not os.path.isfile(self.login_config_path):
            return
        try:
            bad = "%s.bad.%d" % (self.login_config_path, int(time.time()))
            os.replace(self.login_config_path, bad)
            self._log_warning("login_config.json 无效（%s），已备份为 %s 并重置为默认值"
                              % (reason, os.path.basename(bad)))
        except OSError:
            self._log_warning("login_config.json 无效（%s），已重置为默认值" % reason)

    def _load_login_config(self):
        problems = []
        try:
            with open(self.login_config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            self._prune_attempts()
            return
        except (OSError, ValueError, TypeError) as exc:
            # v0.4.0 静默吞掉：文件被截断 → 额度/冷却静默清零，下一次写回把「干净」状态固化。
            self._backup_bad_config("%s: %s" % (type(exc).__name__, redact_error(exc)))
            self._prune_attempts()
            return
        if not isinstance(data, dict):
            # 能解析但形状不对（顶层是数组/字符串/null）——v0.4.1 第一版这里仍然静默清零。
            self._backup_bad_config("顶层不是对象（%s）" % type(data).__name__)
            self._prune_attempts()
            return

        if data.get("mode") in ("cookie", "password"):
            self.login_mode = data["mode"]
        elif "mode" in data:
            problems.append("mode=%r" % (data.get("mode"),))
        if isinstance(data.get("auto_trust"), bool):
            self.auto_trust = data["auto_trust"]
        elif "auto_trust" in data:
            problems.append("auto_trust 不是 bool")
        try:
            self.daily_limit = max(1, min(10, int(data.get("daily_limit", self.daily_limit))))
        except (TypeError, ValueError):
            problems.append("daily_limit=%r" % (data.get("daily_limit"),))
        try:
            self.session_timeout = max(60, min(1800, int(data.get("session_timeout", self.session_timeout))))
        except (TypeError, ValueError):
            problems.append("session_timeout=%r" % (data.get("session_timeout"),))
        if isinstance(data.get("allow_visible_fallback"), bool):
            self.allow_visible_fallback = data["allow_visible_fallback"]
        if isinstance(data.get("prefer_auto"), bool):
            self.prefer_auto = data["prefer_auto"]
        attempts = data.get("attempts")
        if isinstance(attempts, list):
            self._attempts = [
                float(v) for v in attempts
                if isinstance(v, (int, float)) and math.isfinite(float(v))
            ]
        elif "attempts" in data:
            problems.append("attempts 不是数组")
        try:
            cooldown = float(data.get("failure_cooldown_until", 0) or 0)
        except (TypeError, ValueError):
            problems.append("failure_cooldown_until 不是数字")
            cooldown = 0.0
        now = time.time()
        # 只钳上界：手改成远期时间戳 / 系统时钟被向前拨过时，原来会永久锁死。
        if not math.isfinite(cooldown) or cooldown > now + FAILURE_COOLDOWN:
            problems.append("failure_cooldown_until 异常（%r）" % cooldown)
            cooldown = 0.0
        self.failure_cooldown_until = max(0.0, cooldown)
        if problems:
            self._log_warning("login_config.json 有非法字段，已按默认值处理：%s"
                              % redact_error("；".join(problems)))
        before = len(self._attempts)
        self._prune_attempts()
        # v0.5.2：裁剪只发生在内存里，磁盘上会一直留着过期条目。采样脚本、人工
        # 打开 login_config.json 都会看到假的「额度已满」——和运行时不一致。
        # 只在「配置本身没问题、确实裁掉了条目」时写回一次，非法值不借机固化。
        if not problems and isinstance(attempts, list) and len(self._attempts) != before:
            self._save_login_config()

    def set_daily_limit(self, value) -> int:
        """设置「每日自动登录失败次数上限」，值真的变化时落盘。

        背景：``HuaweiLoginManager.__init__`` 会先用 ``login_config.json`` 里的值
        初始化 ``daily_limit``，随后 ``main.py`` 再按插件配置覆盖一次——但那次覆盖
        只改内存。于是磁盘上的旧值会在下次启动被 ``_load_login_config`` 读回来，
        出现「配置页显示 3、``login_config.json`` 写着 10」这种两边不一致。

        统一走这个入口就能保证内存与磁盘同步。值没变时不写盘，避免每次启动都
        无谓地改写文件（``_save_login_config`` 会重写整份配置）。
        """
        with self._lock:
            try:
                new_value = max(1, min(10, int(value)))
            except (TypeError, ValueError):
                return self.daily_limit
            if new_value == self.daily_limit:
                return new_value
            self.daily_limit = new_value
            self._save_login_config()
            return new_value

    def _save_login_config(self, *, strict=False):
        data = {
            "mode": self.login_mode,
            "auto_trust": bool(self.auto_trust),
            "daily_limit": self.daily_limit,
            "session_timeout": self.session_timeout,
            "allow_visible_fallback": bool(self.allow_visible_fallback),
            "prefer_auto": bool(self.prefer_auto),
            "attempts": list(self._attempts),
            "failure_cooldown_until": self.failure_cooldown_until,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        tmp = self.login_config_path + ".tmp.%d.%d" % (os.getpid(), threading.get_ident())
        try:
            parent = os.path.dirname(self.login_config_path) or "."
            os.makedirs(parent, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.login_config_path)
            harden_file_permissions(self.login_config_path)
        except OSError as exc:
            if strict:
                raise
            # 只读目录 / 文件被占用：闸门状态丢了比抛裸 OSError 一路穿到 WebUI 好。
            # v0.4.1 第一版这里会把 PermissionError 抛到 manager.start() 的调用方。
            self._log_warning("写入 login_config.json 失败（%s），本次状态未持久化"
                              % redact_error(exc))
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass

    def _log_warning(self, msg: str):
        try:
            self.plugin.logger.warning("[华为健康登录] " + msg)
        except Exception:
            pass

    def _log_info(self, msg: str):
        try:
            self.plugin.logger.info("[华为健康登录] " + msg)
        except Exception:
            pass

    def set_login_mode(self, mode: str, *, strict=False):
        mode = str(mode or "").strip().lower()
        if mode not in ("cookie", "password"):
            raise LoginFlowError("mode_invalid")
        with self._lock:
            self.login_mode = mode
            if strict:
                self._save_login_config(strict=True)
            else:
                self._save_login_config()

    # ---------- 风控闸门 ----------

    def _quota_tzinfo(self):
        """额度「今日」用的时区：优先插件配置的 timezone，非法或缺失时退回本机时区。"""
        config = getattr(self.plugin, "config", None)
        raw = None
        if config is not None:
            try:
                raw = config.get("timezone")
            except Exception:  # AstrBotConfig 的表现随版本变化，读不到就退回本机时区
                raw = None
        if raw is not None:
            try:
                return parse_timezone(raw)
            except (TypeError, ValueError):
                pass
        return datetime.datetime.now().astimezone().tzinfo

    def _day_window(self):
        """按配置时区算出 (今日 0 点, 明日 0 点) 的时间戳。

        v0.5.2 之前这里用的是「滚动 24 小时」（``now - 24 * 60 * 60``），
        于是前一天下午的三次失败会一直占到第二天同一时刻：凌晨重启就弹
        「今日自动登录失败次数已达上限」，可当天一次都没试过。
        """
        tz = self._quota_tzinfo()
        today = datetime.datetime.now(datetime.timezone.utc).astimezone(tz)
        start = today.replace(hour=0, minute=0, second=0, microsecond=0)
        end = (start + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return start.timestamp(), end.timestamp()

    def _prune_attempts(self):
        now = time.time()
        cutoff, _ = self._day_window()
        # 顺手丢掉未来时间戳：v0.4.0 只裁掉「太旧」的，未来值会永久占满额度。
        self._attempts = [v for v in self._attempts if cutoff <= v <= now + 60]

    def _check_auto_gate(self):
        self._prune_attempts()
        now = time.time()
        if self.failure_cooldown_until > now:
            raise LoginFlowError("cooldown")
        if len(self._attempts) >= self.daily_limit:
            raise LoginFlowError("daily_limit")

    def _record_auto_attempt(self):
        self._prune_attempts()
        self._attempts.append(time.time())
        self._save_login_config()

    def record_auto_failure(self):
        with self._lock:
            self.failure_cooldown_until = time.time() + FAILURE_COOLDOWN
            self._save_login_config()

    def record_auto_success(self, return_quota: bool = True):
        with self._lock:
            self.failure_cooldown_until = 0.0
            # 成功登录必须归还名额：v0.4.0 只清冷却不动 _attempts，
            # 于是「一次成功」就占满了当天唯一额度，50 分钟后 token 过期即全挂。
            # return_quota=False 用于「本次会话根本没记账」（manual=True）。
            if return_quota and self._attempts:
                self._attempts.pop()
            self._save_login_config()

    def clear_cooldown(self):
        """凭据改对/用户手动登录成功后，把 6 小时冷却立刻清掉。"""
        with self._lock:
            if self.failure_cooldown_until:
                self.failure_cooldown_until = 0.0
                self._save_login_config()

    # ---------- 状态 ----------

    def current_session(self):
        with self._lock:
            return self._session

    def is_busy(self) -> bool:
        """当前会话是否还在等用户/页面（NEED_SMS / NEED_CRED / NEED_TRUST 等）。"""
        session = self.current_session()
        if session is None:
            return False
        return (session.is_running() and
                session.snapshot()["state"] not in ("IDLE", "DONE", "FAILED"))

    def status(self) -> dict:
        with self._lock:
            if self._session is None:
                data = {
                    "state": "IDLE",
                    "mode": "manual",
                    "auto_trust": self.auto_trust,
                    "message": STATE_MESSAGES["IDLE"],
                    "deadline_left": 0,
                    "need": {"account": False, "sms": False, "trust": False},
                    "updated_at": "-",
                }
            else:
                data = self._session.snapshot()
            self._prune_attempts()
            _, reset_at = self._day_window()
            data["prefer_auto"] = bool(self.prefer_auto)
            data["daily_used"] = len(self._attempts)
            data["daily_limit"] = int(self.daily_limit)
            # v0.5.2：额度按本地日历日重置，把「什么时候恢复」也告诉前端，
            # 用户不用再猜「请稍后再试」到底是多久。
            data["daily_reset_at"] = int(reset_at)
            data["daily_reset_in"] = max(0, int(reset_at - time.time()))
            data["cooldown_left"] = max(0, int(self.failure_cooldown_until - time.time()))
            data["login_mode"] = self.login_mode
            return data

    def validate_start(self, mode, auto_trust=None, allow_visible_fallback=None,
                       prefer_auto=None):
        """登录前只读检查。网页入口在清缓存之前、同一把状态锁内调用。"""
        mode = str(mode or "manual").strip().lower()
        if mode not in ("manual", "auto"):
            raise LoginFlowError("unsupported")
        for flag, code in ((prefer_auto, "prefer_invalid"), (auto_trust, "trust_invalid"),
                           (allow_visible_fallback, "fallback_invalid")):
            if flag is not None and not isinstance(flag, bool):
                raise LoginFlowError(code)
        if mode == "auto":
            store = getattr(self.plugin, "credentials", None)
            if store is None or not store.available:
                raise LoginFlowError("credentials_unavailable")
            try:
                store.load()
            except CredentialsUnavailableError:
                raise LoginFlowError("credentials_unavailable")
            except CredentialsLockedError:
                raise LoginFlowError("credentials_locked")
            except CredentialsCorruptError:
                raise LoginFlowError("credentials_corrupt")
            except CredentialsError:
                raise LoginFlowError("credentials_missing")
        return mode

    def start(self, mode: str = "manual", auto_trust=None, allow_visible_fallback=None,
              manual: bool = False, prefer_auto=None) -> dict:
        with getattr(self.plugin, "_state_lock", nullcontext()), self._lock:
            if self._session is not None:
                current = self._session.snapshot()
                if current["state"] not in ("DONE", "FAILED"):
                    if self._session.is_running():
                        return current
                    # Recover a stale state left by an unexpectedly terminated worker.
                    self._session.cancel()
            mode = self.validate_start(mode, auto_trust, allow_visible_fallback, prefer_auto)
            background_auto = mode == "auto" and not manual
            if background_auto:
                self._check_auto_gate()
                self._record_auto_attempt()
            if prefer_auto is not None:
                self.prefer_auto = prefer_auto
            if auto_trust is not None:
                self.auto_trust = auto_trust
            if allow_visible_fallback is not None:
                self.allow_visible_fallback = allow_visible_fallback
            if any(v is not None for v in (prefer_auto, auto_trust, allow_visible_fallback)):
                self._save_login_config()
            self._log_info(
                "开始登录：mode=%s manual=%s auto_trust=%s prefer_auto=%s"
                % (mode, manual, self.auto_trust, self.prefer_auto))
            cold_start = background_auto and not self._started_background_auto
            session = HuaweiLoginSession(self, mode=mode, manual=manual, cold_start=cold_start)
            session._attempt_recorded = background_auto
            self._session = session
            session.start()
            if background_auto:
                self._started_background_auto = True
            return session.snapshot()

    def submit_sms(self, code: str) -> dict:
        with self._lock:
            session = self._session
        if session is None:
            raise LoginFlowError("sms_unavailable")
        return session.submit_sms(code)

    def submit_trust(self, choice: str) -> dict:
        with self._lock:
            session = self._session
        if session is None:
            raise LoginFlowError("trust_unavailable")
        return session.submit_trust(choice)

    def cancel(self) -> dict:
        with self._lock:
            session = self._session
        if session is not None:
            session.cancel()
            # 尽力等待资源释放；超时后的旧线程仍被取消标记和独立 profile 隔离。
            session.join(15)
        return self.status()

    def invalidate(self):
        """Invalidate the active worker without waiting while auth state is locked."""
        with getattr(self.plugin, "_state_lock", nullcontext()):
            with self._lock:
                session = self._session
            if session is not None:
                session.cancel()

    def stop(self):
        with self._lock:
            session = self._session
        if session is not None:
            session.cancel()
            session.join(10)
