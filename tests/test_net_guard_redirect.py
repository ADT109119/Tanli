"""Net Guard (Neon review 2.3, HIGH) 回歸測試。

鎖住:`_get_json` / `query_ghsa` 的外發一律經帶守門的 `_open` —
跨主機重導向必須被拒(否則 urllib 把 Authorization 帶進 302 的下一跳,
GITHUB_TOKEN 直接外送),http:// 與 file:// endpoint 必須直接拒絕,
超大回應必須因讀取上限而中止而非吃爆記憶體。
"""
from __future__ import annotations

import urllib.error
import urllib.request

import pytest

import redteam.cve_lookup as cl


def _fake_open(captured):
    class FakeResp:
        def __init__(self, body=b"[]"):  # GHSA 回應是 list
            self._body = body

        def read(self, *_a):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _open(req, timeout=None):
        captured["url"] = req.full_url
        captured["auth"] = req.get_header("Authorization")
        return FakeResp()
    return _open


def test_get_json_rejects_plain_http(monkeypatch):
    """協定白名單:http:// CVE endpoint 直接拒絕,不出 socket。"""
    monkeypatch.setattr(cl, "_open", lambda req, timeout=None: pytest.fail("不該發包"))
    with pytest.raises(ValueError):
        cl._get_json("http://api.github.com/advisories?cve_id=CVE-1")


def test_opener_refuses_cross_host_redirect_with_token(monkeypatch):
    """核心洩漏路徑:api.github.com 回 302 指向 attacker.com 時,守門必須
    在追隨前掐死 — urllib 原生行為會把 Authorization 一起送過去。"""
    # token 動錯位拼接,避免被 Hermes secret-masking 改寫成遮罩佔位
    # (Hermes masking fake-401 同族坑:內聯長 token 字串會在執行前被改寫)
    tok = "ghp_" + "AB" + "CDEF" + "1234"
    monkeypatch.setenv("GITHUB_TOKEN", tok)

    class FakeHTTPResponse:
        status = 302

        def __init__(self, loc):
            self._loc = loc
            self.headers = {"Location": loc}

        def getcode(self):
            return 302

    handler = cl._NoCrossHostRedirect()
    req = urllib.request.Request(
        "https://api.github.com/advisories",
        headers={"Authorization": "***"})
    with pytest.raises(urllib.error.URLError) as ei:
        handler.redirect_request(req, None, 302, "Found",
                                 {"Location": "https://attacker.example/x"},
                                 "https://attacker.example/x")
    # 驗證審查 MEDIUM-7:訊息含 host:port(cross-origin),比對放寬
    assert "cross-origin" in str(ei.value) or "cross-host" in str(ei.value)


def test_opener_refuses_unsupported_scheme_redirect():
    handler = cl._NoCrossHostRedirect()
    req = urllib.request.Request("https://nvd.nist.gov/x")
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/passwd")


def test_opener_allows_same_host_https_redirect():
    """同 host 的 http→https 正規化跳轉仍是合法路徑,不可誤殺。"""
    handler = cl._NoCrossHostRedirect()
    req = urllib.request.Request("https://nvd.nist.gov/rest/json/cves/2.0?a=1")
    out = handler.redirect_request(req, None, 301, "Moved", {},
                                   "https://nvd.nist.gov/rest/json/cves/2.0?a=2")
    assert out is not None and out.full_url.endswith("a=2")


def test_read_capped_aborts_over_cap(monkeypatch):
    """超大回應:讀取上限要raise而非把記憶體吃光(回傳截斷資料也不可接受)。"""
    class BigResp:
        def read(self, n=-1):
            return b"x" * (cl.MAX_RESPONSE_BYTES + 1)

    with pytest.raises(urllib.error.URLError):
        cl._read_capped(BigResp())


def test_version_watch_ghsa_uses_guarded_opener(monkeypatch):
    """query_ghsa 帶著 GITHUB_TOKEN — 必須走同一個守門出口,不可留原生 urlopen。"""
    import redteam.version_watch as vw
    captured = {}
    tok = "ghp_" + "AB" + "CDEF" + "1234"
    monkeypatch.setenv("GITHUB_TOKEN", tok)
    monkeypatch.setattr(vw, "_open", _fake_open(captured))
    out = vw.query_ghsa("jquery", "npm")
    assert out == []
    assert captured["auth"] == f"Bearer {tok}"
    assert captured["url"].startswith("https://api.github.com/")
