"""Offline v0.6.0 workflows: real state, storage and login completion, no Huawei traffic."""

import asyncio
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import boot
import requests

boot.install_paths()
from astrbot.api.web import request

import hw_auth
import hw_client
import hw_login
import hw_webapi


def cookies(tag):
    return hw_auth.cookies_from_fields({"CASTGC": "example-ticket-" + tag, "sid": "example-sid-" + tag})


def records():
    return [{"startTime": 1788541200000000000,
             "value": [{"fieldName": "all_sleep_time", "integerValue": 435}]}]


def live_token(plugin):
    plugin.store.set("token", {"token": "example-old", "expire_at": time.time() + 3600})


def offline_browser(session):
    session._auth = session.plugin.auth
    session._auth._call = Mock(return_value={"result": {"cookies": cookies("A")}})
    session._auth._js = Mock(return_value=time.time() + 3600)
    session._auth._stop_process = Mock(return_value=True)
    session._submitted_account = session.plugin.credentials.load()["account"]
    return "example-renewed"


class Flows(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="health-v060-", dir=boot.TMP)
        self.addCleanup(root.cleanup)
        self.main = boot.load_main(data_dir=root.name)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(hw_client, "_MIN_REQUEST_INTERVAL", 0))
        self.stack.enter_context(patch.object(hw_login.HuaweiLoginSession, "_try_visible_fallback",
                                              return_value=False))
        for cls, method in [(requests.Session, "request"), (hw_auth.HuaweiAuth, "fetch_token"),
                            (hw_login.HuaweiLoginSession, "_launch")]:
            self.stack.enter_context(patch.object(cls, method, side_effect=AssertionError("offline only")))
        self.event = boot.allowed_event()

    def plugin(self, **cfg):
        p = boot.make_plugin(self.main, **cfg)
        self.addAsyncCleanup(p.terminate)
        return p

    async def password(self):
        p = self.plugin()
        await p._save_account_credentials("example-A", "example-test-value")
        browser = self.stack.enter_context(patch.object(
            hw_login.HuaweiLoginSession, "_begin_auto_login", autospec=True, side_effect=offline_browser))
        return p, browser

    async def test_first_query_shares_login_and_hits_cache(self):
        p, browser = await self.password()
        with patch.object(hw_client.HuaweiHealthClient, "sleep_records", return_value=records()) as get:
            values = await asyncio.wait_for(
                asyncio.gather(*(p.health_sleep(self.event) for _ in range(5))), 8)
            self.assertTrue(all("435" in value for value in values), values)
            self.assertEqual(await p.health_sleep(self.event), values[0])
            get.assert_called_once_with(7)
        self.assertEqual(p.login_manager.status()["state"], "DONE")
        browser.assert_called_once()

    async def test_expired_password_token_recovers_in_the_same_call(self):
        p, browser = await self.password()
        live_token(p)
        seen = []

        def sleep(client, days):
            seen.append(client.token)
            if client.token == "example-old":
                raise hw_client.AuthExpired("401")
            return records()

        with patch.object(hw_client.HuaweiHealthClient, "sleep_records", sleep):
            self.assertIn("435", await p.health_sleep(self.event))
            self.assertIn("435", await p.health_sleep(self.event))
        self.assertEqual(seen, ["example-old", "example-renewed"])
        browser.assert_called_once()

    async def test_second_401_does_not_trigger_a_login_loop(self):
        p, browser = await self.password()
        live_token(p)
        with patch.object(hw_client.HuaweiHealthClient, "sleep_records",
                          side_effect=hw_client.AuthExpired("401")) as get:
            self.assertIn("失效", await p.health_sleep(self.event))
        self.assertEqual(get.call_count, 2)
        browser.assert_called_once()
        self.assertIsNone(p.store.get(p._query_key("sleep:7")))

    async def test_cold_composite_restarts_every_section_under_original_deadline(self):
        p, browser = await self.password()
        observed = []
        original = p._run_items_once

        async def capture(specs, timeout, deadline, allow_refresh):
            observed.append((deadline, allow_refresh))
            return await original(specs, timeout, deadline, allow_refresh)

        with (patch.object(p, "_run_items_once", capture),
              patch.object(hw_client.HuaweiHealthClient, "sleep_records", return_value=records()),
              patch.object(hw_client.HuaweiHealthClient, "activities", return_value=[]),
              patch.object(hw_client.HuaweiHealthClient, "resting_heart_rate", return_value={})):
            text = await p.health_today(self.event)
        for item in ("【静息心率】", "【睡眠】", "【近期运动】"):
            self.assertIn(item, text)
        self.assertNotIn("作废", text)
        self.assertEqual(observed, [(observed[0][0], True), (observed[0][0], False)])
        browser.assert_called_once()

    async def test_preauthed_token_avoids_second_login(self):
        p, browser = await self.password()
        await p._token()
        with patch.object(hw_client.HuaweiHealthClient, "sleep_records", return_value=records()):
            self.assertIn("435", await p.health_sleep(self.event))
        browser.assert_called_once()

    async def test_explicit_change_after_renewal_cannot_restart_query(self):
        p, browser = await self.password()
        get_client = p._client

        async def replace_account(*args, **kwargs):
            client = await get_client(*args, **kwargs)
            await p._save_account_credentials("example-B", "example-other")
            return client

        p._client = AsyncMock(side_effect=replace_account)
        with patch.object(hw_client.HuaweiHealthClient, "sleep_records") as get:
            self.assertIn("作废", await p.health_sleep(self.event))
            get.assert_not_called()
        p._client.assert_awaited_once()
        browser.assert_called_once()
        self.assertIsNone(p.store.get(p._query_key("sleep:7")))

    async def test_login_preflight_rejection_preserves_cookie_channel(self):
        p = self.plugin()
        p.auth.save_cookies(cookies("A"))
        live_token(p)
        p.store.set("old-snapshot", 123, ttl=600)
        api = hw_webapi.HuaweiHealthWebApi(p)
        old = (p._auth_epoch, p._data_epoch, p.login_manager.auto_trust)
        for body in ({"mode": "auto", "auto_trust": not old[2]},
                     {"mode": "invalid"}, {"mode": "manual", "prefer_auto": "invalid"}):
            request.body = body
            self.assertEqual((await api.login_start())["status_code"], 409)
            self.assertEqual(old, (p._auth_epoch, p._data_epoch, p.login_manager.auto_trust))
            self.assertFalse(p._state_error)
            self.assertEqual(p.store.get("old-snapshot"), 123)
            self.assertEqual(await p._token(), "example-old")
        with patch.object(hw_client.HuaweiHealthClient, "sleep_records", return_value=records()):
            self.assertIn("435", await p.health_sleep(self.event))

    async def test_clear_survives_two_reloads_and_new_import(self):
        raw = {"cookie_CASTGC": "example-ticket-A", "cookie_sid": "example-sid-A"}
        p = self.plugin(**raw)
        await p.initialize()
        self.assertTrue(p.auth.load_cookies())
        await p._save_account_credentials("example-B", "example-other")
        path = Path(p.auth._marker_path())
        path.unlink()  # even installations missing the original import marker
        self.assertEqual((await hw_webapi.HuaweiHealthWebApi(p).clear_cookie())["status_code"], 200)
        self.assertTrue(all(not p.config[k] for k in hw_webapi.SENSITIVE_KEYS))
        for _ in range(2):
            p = self.plugin(**raw)  # simulate the original settings being restored from backup
            await p.initialize()
            self.assertFalse(p.auth.load_cookies())
            self.assertEqual(p.credentials.load()["account"], "example-B")
        request.body = {"fields": {"CASTGC": "example-ticket-C", "sid": "example-sid-C"}}
        self.assertEqual((await hw_webapi.HuaweiHealthWebApi(p).import_cookie())["status_code"], 200)
        new = self.plugin(**raw)
        await new.initialize()
        self.assertIn("example-sid-C", [c["value"] for c in new.auth.load_cookies()])

    async def test_first_query_after_explicit_cookie_replacement_uses_new_binding(self):
        p = self.plugin()
        p.auth.save_cookies(cookies("A"))
        previous = p._cookie_owner_source(p.auth.load_cookies())
        p.store.bind_auth_cache(p._cookie_binding(previous))
        request.body = {"fields": {"CASTGC": "example-ticket-B", "sid": "example-sid-B"}}
        response = await hw_webapi.HuaweiHealthWebApi(p).import_cookie()
        self.assertEqual(response["status_code"], 200)

        async def authenticate(auth):
            digest = auth.cache_cookie_digest(auth.load_cookies())
            auth.authenticated_cookie_digests = (digest, digest)
            return "example-new"

        p._fetch_auth = authenticate
        with patch.object(hw_client.HuaweiHealthClient, "sleep_records", return_value=records()):
            self.assertIn("435", await p.health_sleep(self.event))
        self.assertNotEqual(p.store.current_auth_binding()[2], previous)

    async def test_failed_marker_replace_preserves_recoverable_cookie(self):
        p = self.plugin(cookie_CASTGC="example-ticket-A", cookie_sid="example-sid-A")
        await p.initialize()
        before = Path(p.cookie_file).read_bytes()
        with patch.object(hw_auth.HuaweiAuth, "_write_config_marker", side_effect=OSError("simulated")):
            response = await hw_webapi.HuaweiHealthWebApi(p).clear_cookie()
        self.assertEqual(response["status_code"], 500)
        self.assertEqual(Path(p.cookie_file).read_bytes(), before)
        self.assertTrue(p._state_error)
        self.assertEqual((await hw_webapi.HuaweiHealthWebApi(p).clear_cookie())["status_code"], 200)
        self.assertFalse(p._state_error)

    async def test_shared_ttl_is_independent_of_query_order(self):
        p = self.plugin()
        live_token(p)
        for method in ("resting_heart_rate", "hrv_stats", "stress_stats", "body_weight",
                       "heart_rate_zones", "athletic_performance", "personal_bests",
                       "sleep_records", "activities"):
            value = [] if method in ("sleep_records", "activities") else {}
            self.stack.enter_context(patch.object(hw_client.HuaweiHealthClient, method, return_value=value))
        for ttl in (30, 7200, 0):
            for first in (True, False):
                with self.subTest(ttl=ttl, single_first=first):
                    p._clear_health_cache()
                    p.config["data_ttl"] = ttl
                    start = time.time()
                    if first:
                        await p.health_sleep(self.event)
                        await p.health_performance(self.event)
                    items = await p._overview_items()
                    self.assertTrue(all(it["ok"] for it in items), items)
                    if not first:
                        await p.health_sleep(self.event)
                        await p.health_performance(self.event)
                    conn = sqlite3.connect(p.db_path)
                    try:
                        rows = conn.execute("SELECT expire_at FROM kv WHERE k!='token'").fetchall()
                    finally:
                        conn.close()
                    self.assertEqual(len(rows), 9 if ttl else 0)
                    for (expires,) in rows:
                        self.assertTrue(start + ttl - 1 <= expires <= time.time() + ttl + 1)

    async def test_business_failure_is_never_cached_or_reported_as_valid(self):
        p = self.plugin()
        live_token(p)
        response = Mock(status_code=200, headers={})
        response.json.return_value = {"success": False, "code": 500, "message": "example-private-error"}
        with (patch.object(requests.Session, "get", return_value=response) as get,
              patch.object(requests.Session, "post", return_value=response)):
            for _ in range(2):
                text = await p.health_sleep(self.event)
                self.assertIn("业务失败", text)
                self.assertNotIn("example-private-error", text)
            self.assertEqual(get.call_count, 2)
            self.assertNotIn("实测：token 可用", await p.health_status(self.event))
        self.assertIsNone(p.store.get(p._query_key("sleep:7")))

    async def test_real_empty_result_still_caches(self):
        p = self.plugin()
        live_token(p)
        response = Mock(status_code=200, headers={})
        response.json.return_value = {"code": 0, "success": True, "total": 0, "healthRecords": []}
        with patch.object(requests.Session, "get", return_value=response) as get:
            for _ in range(2):
                self.assertIn("没有睡眠记录", await p.health_sleep(self.event))
            get.assert_called_once()
        self.assertEqual(p.store.get(p._query_key("sleep:7")), [])

    async def test_activity_total_survives_snapshot(self):
        p = self.plugin()
        live_token(p)
        response = Mock(status_code=200, headers={})
        rows = [{"endTime": 1788541200000, "distance": 1200}] * 2
        response.json.return_value = {"total": "12", "activityRecords": rows}
        with patch.object(requests.Session, "post", return_value=response) as post:
            for _ in range(2):
                text = await p.health_activities(self.event, days=30, limit=2)
                self.assertIn("共 12 条，显示最近 2 条", text)
            post.assert_called_once()
        for envelope in ({}, {"total": True}, {"total": -1}, {"total": 1}, {"total": "12.3"}):
            text = p._fmt_acts(hw_client.ActivityRecords(rows, envelope), limit=1)
            self.assertIn("显示最近 1 条", text)
            self.assertNotIn("共", text)

    def test_daily_weight_skips_missing_and_non_weight_metrics(self):
        raw = {"groupResults": [{"groupStatistics": [
            {"fieldName": "weight", "startDay": 20261201, "statistics": {"AVG": 63.2}},
            {"fieldName": "bodyWeight", "startDay": 20261202, "statistics": {"AVG": None, "MAX": 65}},
            {"fieldName": "weight", "startDay": 20261203, "statistics": {"AVG": None}},
            {"fieldName": "bmi", "startDay": 20261204, "statistics": {"AVG": 21}},
        ]}]}
        text = self.main.HuaweiHealthPlugin._fmt_weight(hw_client._parse_stats(raw))
        self.assertIn("2026-12-01", text)
        self.assertIn("63.2 kg", text)
        self.assertIn("2026-12-02", text.splitlines()[0])
        self.assertIn("65 kg", text)
        for wrong in ("None", "21 kg", "2026-12-03", "2026-12-04"):
            self.assertNotIn(wrong, text)

    def test_clear_failure_flags_override_empty_hints(self):
        for payload in ({"success": False}, {"success": "false", "total": 0},
                        {"code": "503", "healthRecords": []}, {"status": "FAILED"},
                        {"code": 0, "data": {"success": False, "count": 0}}):
            with self.subTest(payload=payload):
                response = Mock(status_code=200)
                response.json.return_value = payload
                with self.assertRaises(hw_client.BusinessError):
                    hw_client.HuaweiHealthClient._handle(response)
                self.assertFalse(hw_client.looks_like_legit_empty(payload))
        for payload in ({"code": 0}, {"code": "200", "total": 0}, {"code": 100027, "records": []}):
            self.assertTrue(hw_client.looks_like_legit_empty(payload, ("records",)))

    async def test_unrelated_save_never_drops_plaintext_cookie_or_claims_encryption(self):
        p = self.plugin(cookie_CASTGC="example-ticket-A", cookie_sid="example-sid-A")
        await p.initialize()
        file = Path(p.cookie_file)
        file.write_text(json.dumps(cookies("A")), encoding="utf-8")
        original = file.read_bytes()
        api = hw_webapi.HuaweiHealthWebApi(p)
        request.body = {"revision": api._config_revision(), "values": {"data_ttl": 123}}
        response = await api.post_config()
        self.assertEqual(response["status_code"], 200)
        self.assertIn("旧 Cookie 配置仍保留", response["payload"]["message"])
        self.assertIn("导入", response["payload"]["message"])
        self.assertNotIn("登录态保存在加密文件", response["payload"]["message"])
        self.assertEqual(file.read_bytes(), original)
        self.assertEqual(p.config["cookie_sid"], "example-sid-A")
        self.assertEqual(p.auth.cookie_storage_status()["mode"], "plaintext")


if __name__ == "__main__":
    unittest.main()
