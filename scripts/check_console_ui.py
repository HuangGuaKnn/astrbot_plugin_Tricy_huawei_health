"""Playwright check with an offline parent frame. No deployed bot or live web requests.
Usage: python -B check_console_ui.py PLUGIN_ROOT ASTRBOT_SOURCE [SCREENSHOT_DIR]
Needs playwright and a local Chromium install. No code in either input directory is altered.
"""

import json
import re
import sys
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

plugin, ab = (Path(arg).resolve() for arg in sys.argv[1:3])
template = ab / "dashboard/src/components/plugins/PluginViewFrame.vue"
if not template.exists():
    template = ab / "dashboard/src/views/PluginPagePage.vue"
sandbox = re.search(r'<iframe\b[^>]*\bsandbox="([^"]+)"', template.read_text(encoding="utf-8"), re.S)[1]
sdk = (ab / "astrbot/dashboard/plugin_page_bridge.js").read_text(encoding="utf-8")
html = (plugin / "pages/health_console/index.html").read_text(encoding="utf-8")
version = re.search(r"^version:\s*(\S+)", (plugin / "metadata.yaml").read_text(encoding="utf-8"), re.M)[1]
screens = Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else None
if screens:
    screens.mkdir(exist_ok=True, parents=True)
schema = json.loads((plugin / "_conf_schema.json").read_text(encoding="utf-8"))
values = {k: v.get("default", {}) for k, v in schema.items()}
values["permission_settings"] = {
    k: v["default"] for k, v in schema["permission_settings"]["items"].items()
}
config = {
    "schema": schema,
    "values": values,
    "meta": {
        "revision": "1",
        "has_value": {},
        "bounds": {},
        "sensitive": [k for k in schema if k.startswith("cookie_")],
    },
}
fixtures = {
    "page/status": {
        "version": version,
        "login_mode": "cookie",
        "permission": values["permission_settings"],
    },
    "page/overview": {
        "at": "sample A",
        "items": [{"title": "合成数据", "text": "sample-A-435", "ok": True}],
    },
    "page/config": config,
    "page/credentials/status": {"available": True, "mode": "cookie"},
    "page/login/status": {"state": "IDLE", "prefer_auto": True},
    "page/login/start": {"state": "NEED_CRED"},
    "page/login/cancel": {"state": "FAILED"},
    "page/credentials": {"mode": "password", "available": True, "password_set": True},
}
# Host sends the same protocol messages as a plugin page. Only endpoint names are recorded.
parent = """<!doctype html><meta charset="utf-8">
<script>
window.calls=[];
const data=__FIXTURES__;
addEventListener("message", e=>{
  const m=e.data;
  if (!m || m.channel!=="astrbot-plugin-page" || e.source!==document.querySelector("iframe").contentWindow) return;
  const send=msg=>e.source.postMessage({channel:m.channel,...msg},"*");
  if (m.kind==="ready") send({kind:"context",context:{target:"plugin_page", locale:"zh-CN"}});
  if (m.kind==="request"){
    calls.push(m.action+" "+m.endpoint);
    if(m.endpoint==="page/credentials" && m.body?.mode==="password"){
      data["page/credentials/status"]=data[m.endpoint];
      data["page/status"].login_mode="password";
    }
    if(m.endpoint==="page/credentials" && m.body?.clear){
      data["page/credentials/status"]={available:true,mode:"cookie"};
      data["page/status"].login_mode="cookie";
    }
    if(m.endpoint==="page/login/start") window.loginMode=m.body.mode;
    if(m.endpoint==="page/config" && m.action==="api:post"){
      const cfg=data[m.endpoint];
      const correct=m.body.revision===cfg.meta.revision;
      if(cfg.meta.revision==="1"){
        cfg.meta.revision="2";
        send({kind:"response",requestId:m.requestId,ok:false,error:"配置保存失败"});
        return;
      }
      if(!correct){
        send({kind:"response",requestId:m.requestId,ok:false,error:"revision mismatch"});
        return;
      }
      cfg.meta.revision=String(Number(cfg.meta.revision)+1);
      if(m.body.values.data_ttl) cfg.values.data_ttl=m.body.values.data_ttl;
      send({kind:"response",requestId:m.requestId,ok:true,data:{
        ...cfg,applied:Object.keys(m.body.values),message:"设置已写入"}});
      return;
    }
    if(m.endpoint==="page/overview" && window.holdNext){
      window.holdNext=false;
      window.releaseOld=()=>send({kind:"response",requestId:m.requestId,ok:true,
        data:{at:"stale date",items:[{title:"old",text:"stale result",ok:true}]}});
      return;
    }
    const value=m.endpoint==="page/credentials" ? data["page/credentials/status"] : data[m.endpoint];
    send({kind:"response",requestId:m.requestId,ok:true,data:value||{}});
  }
});
</script>
<iframe width="1150" height="830" sandbox="__FLAGS__" referrerpolicy="no-referrer" src="/view"></iframe>
""".replace("__FIXTURES__", json.dumps(fixtures, ensure_ascii=True)).replace("__FLAGS__", sandbox)


def run(browser, embedded, mobile):
    context = browser.new_context(viewport={"width": 360, "height": 760} if mobile else {"width": 1220, "height": 900}, offline=True)
    page = context.new_page()
    page.set_default_timeout(5500)
    direct = []
    login_modes = []
    local = json.loads(json.dumps(fixtures))
    host = parent
    if mobile:
        host = parent.replace('width="1150" height="830"', 'width="330" height="730"')
    errors = []
    logs = []
    dialogs = []

    def handler(route):
        req = route.request
        u = urlsplit(req.url)
        if u.hostname != "ui.example.invalid":
            route.abort()
            return
        paths = {
            "/": (host, "text/html"),
            "/view": (html, "text/html"),
            "/api/plugin/page/bridge-sdk.js": (sdk, "text/javascript"),
        }
        if u.path in paths:
            src, typ = paths[u.path]
            route.fulfill(status=200, content_type=typ + "; charset=utf-8", body=src)
        elif "/page/" in u.path:
            key = "page/" + u.path.split("/page/")[-1]
            direct.append("api:" + req.method.lower() + " " + key)
            if key == "page/credentials":
                saved = req.post_data_json.get("mode") == "password"
                local["page/credentials/status"] = local[key] if saved else {"mode": "cookie", "available": True}
                local["page/status"]["login_mode"] = local["page/credentials/status"]["mode"]
                key = "page/credentials/status"
            if key == "page/login/start":
                login_modes.append(req.post_data_json.get("mode"))
            if key == "page/config" and req.method == "POST":
                cfg = local[key]
                body = req.post_data_json
                assert body["revision"] == cfg["meta"]["revision"]
                if body["revision"] == "1":
                    cfg["meta"]["revision"] = "2"
                    route.fulfill(status=500, json={"status": "error", "message": "配置保存失败",
                                                     "retry_revision": "2"})
                    return
                cfg["meta"]["revision"] = str(int(body["revision"]) + 1)
                if "data_ttl" in body["values"]:
                    cfg["values"]["data_ttl"] = body["values"]["data_ttl"]
                route.fulfill(status=200, json={"status": "ok", "data": {
                    **cfg, "applied": list(body["values"]), "message": "设置已写入"}})
                return
            route.fulfill(status=200, json={"status": "ok", "data": local.get(key, {})})
        else:
            route.abort()

    def accept(d):
        dialogs.append(d.type)
        d.accept()

    page.on("console", lambda m: logs.append(m.text))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", accept)
    context.route("**/*", handler)
    page.goto("https://ui.example.invalid/" if embedded else "https://ui.example.invalid/view")
    view = page.frame_locator("iframe") if embedded else page
    L = view.locator

    def tab(key):
        L('[data-tab="' + key + '"]').click()

    def calls():
        return page.evaluate("window.calls") if embedded else list(direct)

    def opened(selector):
        L(selector).click()
        expect(L("#confirmDialog")).to_be_visible()
        assert L("#confirmCancel").evaluate("b=>b===document.activeElement")

    def check_dialog(selector, endpoint=None, dirty=None):
        previous = calls().count(endpoint)
        for action in ("cancel", "escape"):
            opened(selector)
            if action == "cancel":
                L("#confirmCancel").click()
            else:
                page.keyboard.press("Escape")
            expect(L("#confirmDialog")).to_be_hidden()
            expect(L(selector)).to_be_focused()
            assert calls().count(endpoint) == previous
            if dirty:
                expect(field).to_have_value(dirty)
        opened(selector)
        if selector == "#btnClear" and screens and embedded:
            page.screenshot(path=str(screens / ("phone.png" if mobile else "desktop.png")))
        box = L("#confirmDialog").bounding_box()
        assert box and 0 <= box["x"] < box["x"] + box["width"] <= page.viewport_size["width"]
        # 同步连点后必须等 close 事件和业务响应完成，再检查请求次数。
        L("#confirmAccept").evaluate("b=>{b.click();b.click()}")
        expect(L("#confirmDialog")).to_be_hidden()
        if dirty:
            expect(field).to_have_value("600")
        else:
            messages = {
                "#btnRefresh": ("#opMsg", "已清空"),
                "#btnCredentialClear": ("#credentialMsg", "账号密码凭据已清除"),
                "#btnClear": ("#ckMsg", "已清除"),
            }
            node, text = messages[selector]
            expect(L(node)).to_contain_text(text)
            expect(L(selector)).to_be_enabled()
        if endpoint:
            assert calls().count(endpoint) == previous + 1, (selector, calls())

    expect(L("#ver")).to_have_text(version)
    tab("login")
    expect(L("#loginModeHint")).to_contain_text("手动登录")
    expect(L("#loginUseAuto")).not_to_be_checked()
    expect(L("#loginUseAuto")).to_be_disabled()
    L("#btnLoginStart").click()
    expect(L("#btnLoginCancel")).to_be_enabled()
    assert (page.evaluate("window.loginMode") if embedded else login_modes[-1]) == "manual"
    L("#btnLoginCancel").click()
    expect(L("#btnLoginStart")).to_be_enabled()
    tab("overview")
    L("#btnOverviewQuick").click()
    expect(L("#overview")).to_contain_text("sample-A-435")
    expect(L("#ovAt")).to_contain_text("sample A")
    tab("login")
    L("#credentialAccount").fill("sample-B")
    L("#credentialPassword").fill("example-unused")
    L("#btnCredentialSave").click()
    expect(L("#credentialMsg")).to_contain_text("已加密保存")
    expect(L("#c_mode")).to_contain_text("账号密码模式")
    expect(L("#credentialState")).to_contain_text("账号密码模式")
    expect(L("#loginUseAuto")).to_be_checked()
    tab("data")
    expect(L("#overview")).to_be_empty()
    expect(L("#ovAt")).to_be_empty()
    expect(L("#btnOvToggle")).to_be_disabled()
    themes = []
    for _ in range(3):
        L("#themeBtn").click()
        themes.append(L("#themeBtn").inner_text())
    assert themes == ["主题：浅色", "主题：深色", "主题：自动"], themes
    if embedded:
        page.evaluate("window.holdNext=true")
        L("#btnOverview").click()
        page.wait_for_function("typeof window.releaseOld === 'function'")
    tab("overview")
    check_dialog("#btnRefresh", "api:post page/refresh")
    tab("data")
    L("#btnOverview").click()
    expect(L("#overview")).to_contain_text("sample-A-435")
    if embedded:
        page.evaluate("window.releaseOld()")
        # 追加一次桥接交互，让旧消息有机会到达并触发回调。
        tab("overview")
        L("#btnStatus").click()
        expect(L("#opMsg")).to_contain_text("状态已刷新")
        expect(L("#overview")).to_contain_text("sample-A-435")
        expect(L("#ovAt")).not_to_contain_text("stale")
    tab("login")
    check_dialog("#btnCredentialClear", "api:post page/credentials")
    expect(L("#overview")).to_be_empty()
    expect(L("#loginUseAuto")).to_be_disabled()
    if mobile:
        L("#themeBtn").click()
        L("#themeBtn").click()
    check_dialog("#btnClear", "api:post page/cookie/clear")
    tab("config")
    field = L('[data-path="data_ttl"] input')
    expect(field).to_have_value("600")
    field.fill("123")
    check_dialog("#btnCfgReset", dirty="123")
    field.fill("222")
    check_dialog("#btnCfgReload", "api:get page/config", dirty="222")
    field.fill("127")
    L("#btnCfgSave").click()
    expect(L("#cfgMsg")).to_contain_text("配置保存失败")
    expect(L("#btnCfgSave")).to_be_enabled()
    expect(field).to_have_value("127")
    assert calls().count("api:post page/config") == 1
    L("#btnCfgSave").click()
    expect(L("#cfgMsg")).to_contain_text("设置已写入")
    expect(L("#btnCfgSave")).to_be_disabled()
    expect(field).to_have_value("127")
    assert calls().count("api:post page/config") == 2
    tab("data")
    L("#btnOverview").click()
    expect(L("#overview")).to_contain_text("sample-A-435")
    tab("config")
    for key in ("cookie_CASTGC", "cookie_sid"):
        L(f'[data-path="{key}"] input').fill("example-overview-replacement")
    L("#btnCfgSave").click()
    expect(L("#btnCfgSave")).to_be_disabled()
    expect(L("#overview")).to_be_empty()
    expect(L("#ovAt")).to_be_empty()
    expect(L("#cfgState")).to_contain_text("revision 4")
    assert calls().count("api:post page/config") == 3
    assert not errors, errors
    assert not dialogs and not any("allow-modals" in msg for msg in logs)
    assert not L("html").evaluate("el=>el.scrollWidth > el.clientWidth + 1")
    print(f"{ab.name} {version} Chromium {browser.version} embedded={embedded} mobile={mobile} OK",
          flush=True)
    context.close()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="health-ui-") as tmp, chdir(tmp), sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            for embedded, mobile in ((True, False), (True, True), (False, False)):
                run(browser, embedded, mobile)
        finally:
            browser.close()
