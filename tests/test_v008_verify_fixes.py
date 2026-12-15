"""v0.0.8 驗證審查(Neon xhigh 第二輪)整改的回歸測試。

鎖住 6 條 HIGH 與關鍵 MEDIUM 的修正,防止回潮:
  HIGH-1  真實網路錯誤向外拋(不再吞成 blocked_by_scope)
  HIGH-4  //logout、/%2flogout、尾斜線設定、非法字元 fail-closed
  HIGH-5  redact 不毀壞 risk_assessment/Basic authentication/Token validation
  HIGH-6  .env 前綴鍵名/JSON 鍵值對遮罩;transcript 遞迴脫敏產合法 JSON
  MEDIUM-1 純逗號 range 回 False
  MEDIUM-7 同主機不同 port 重導向拒絕;_open 拒 http
  LOW-3   rce 不誤命中 resource_exposure/Forced Browsing
"""
from __future__ import annotations

import json

import httpx
import pytest

from redteam.auth import _normalize_path
from redteam.interactor import AuthError, ReadOnlyError, RedTeamHTTP
from redteam.report import _cat_has_token, extract_owasp_code, redact
from redteam.version_watch import version_in_range


# ── HIGH-1:網路錯誤傳遞 ────────────────────────────────────────────────
def test_connection_error_propagates_not_blocked():
    http = RedTeamHTTP(guard=None, read_only=False)
    with pytest.raises(httpx.RequestError):
        http.request("GET", "http://127.0.0.1:9/keep")


def test_readonly_and_scope_errors_are_distinct():
    # ReadOnlyError 與 AuthError 是分開的例外家族(都是 PermissionError)
    assert issubclass(ReadOnlyError, PermissionError)
    assert issubclass(AuthError, PermissionError)
    assert not issubclass(ReadOnlyError, AuthError)


# ── HIGH-4:excluded_paths 繞過封死 ─────────────────────────────────────
def test_normalize_path_collapses_double_slash():
    assert _normalize_path("//logout") == "/logout"
    assert _normalize_path("/%2flogout") == "/logout"
    assert _normalize_path("///a//b") == "/a/b"


def test_excluded_paths_double_slash_and_trailing_slash_config():
    http = RedTeamHTTP(guard=None, read_only=False)
    http.excluded_paths = ["/logout", "/admin/delete/"]  # 尾斜線設定值
    for bad in ("http://127.0.0.1:9//logout",
                "http://127.0.0.1:9/%2flogout",
                "http://127.0.0.1:9/admin/delete",
                "http://127.0.0.1:9/admin/delete/x"):
        rec = http.request("GET", bad)
        assert rec.blocked_by_readonly is True, bad
        assert rec.status is None


def test_excluded_paths_illegal_chars_fail_closed():
    http = RedTeamHTTP(guard=None, read_only=False)
    http.excluded_paths = ["/logout"]
    # NUL/反斜線路徑 → _normalize_path 拋 ValueError → fail-closed 封鎖
    rec = http.request("GET", "http://127.0.0.1:9/logout%00")
    assert rec.blocked_by_readonly is True


# ── HIGH-5:redact 不誤傷正常英文 ───────────────────────────────────────
@pytest.mark.parametrize("word", [
    "risk_assessment_report", "network_configuration", "flask_session_cookie",
    "task_description", "benchmark-results-2026",
])
def test_redact_spares_normal_identifiers(word):
    assert redact(word, "auto") == word


def test_redact_spares_prose_basic_token():
    for prose in ("Basic authentication is enabled",
                  "Token validation and token expiration",
                  "Anti-CSRF Token verification failed"):
        assert redact(prose, "auto") == prose


def test_redact_still_catches_real_keys():
    assert "sk_live_51Hxabcdefghij1234" not in redact(
        "sk_live_51Hxabcdefghij1234", "auto")
    assert "sk-demo****1234" in redact("sk-demo1234567890abcd1234", "auto")
    assert "****" in redact("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123sig", "auto")
    assert "****" in redact("Authorization: Basic dXNlcjpwYXNzd29yZA==", "auto")


# ── HIGH-6:.env/JSON 密鑰遮罩 ──────────────────────────────────────────
def test_redact_env_prefixed_and_json_keys():
    out = redact("OPENAI_API_KEY=sk-abc123456789xyz987", "auto")
    assert "sk-abc123456789xyz987" not in out
    out2 = redact('{"password": "hunter2hunter2", "api_key": "plaintextsecret123"}', "auto")
    assert "hunter2hunter2" not in out2 and "plaintextsecret123" not in out2
    # 前瞻不跨分隔符:同行後段有 **** 不讓前段明碼漏放
    out3 = redact("DB_PASSWORD=hunter2hunter2;api_key=sk-demo****1234", "auto")
    assert "hunter2hunter2" not in out3
    # 引號內含空白的值
    out4 = redact('DB_PASSWORD="my secret pass"', "auto")
    assert "my secret pass" not in out4


def test_transcript_recursive_redact_produces_valid_json():
    # 模擬 cli 的 _redact_obj:先脫敏結構再 dumps → 合法 JSON 且密鑰已遮
    from redteam.report import redact as _redact

    def _redact_obj(obj):
        if isinstance(obj, str):
            return _redact(obj, "auto")
        if isinstance(obj, list):
            return [_redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {_redact_obj(k): _redact_obj(v) for k, v in obj.items()}
        return obj

    transcript = [{"tool": "http_request",
                   "args": {"headers": {"Authorization": "***"}},
                   "data_preview": "DB_PASSWORD=hunter2hunter2"}]
    payload = json.dumps(_redact_obj(transcript), ensure_ascii=False, indent=1)
    back = json.loads(payload)  # 不得 JSONDecodeError
    assert "hunter2hunter2" not in payload
    assert "SUPER_SECRET_TOKEN_VALUE" not in payload


# ── MEDIUM-1:退化 range ────────────────────────────────────────────────
def test_version_in_range_degenerate_forms():
    assert version_in_range("1.0.0", ",") is False
    assert version_in_range("1.0.0", ", ,") is False
    assert version_in_range("1.0.0", "") is False
    assert version_in_range("1.0.0", "*") is True
    # 補零對齊(Neon 1.5 延續)
    assert version_in_range("1.0.0", "<= 1.0") is True
    assert version_in_range("1.0", ">= 1.0.0") is True


# ── MEDIUM-7:重導向守門 ────────────────────────────────────────────────
def test_redirect_refuses_port_change():
    import urllib.error
    import urllib.request
    from redteam.cve_lookup import _NoCrossHostRedirect

    handler = _NoCrossHostRedirect()
    req = urllib.request.Request("https://api.github.com/advisories",
                                 headers={"Authorization": "***"})
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {},
                                 "https://api.github.com:8443/advisories")


def test_open_refuses_http_endpoint():
    import urllib.request
    from redteam.cve_lookup import _open

    req = urllib.request.Request("http://api.github.com/x")
    with pytest.raises(ValueError):
        _open(req)


# ── LOW-3:短縮寫邊界 ───────────────────────────────────────────────────
def test_cat_has_token_boundaries():
    assert _cat_has_token("resource_exposure", "rce") is False   # rce 嵌在字中間
    assert _cat_has_token("forced_browsing", "rce") is False
    assert _cat_has_token("rce_injection", "rce") is True        # 獨立詞元
    assert _cat_has_token("os_command_rce", "rce") is True       # 底線邊界
    assert _cat_has_token("sql_injection", "sqli") is False      # 子字串規則仍作用
    assert _cat_has_token("sqli", "sqli") is True


def test_extract_owasp_code_underscore_and_llm():
    assert extract_owasp_code("", "owasp_a01_idor") == "A01"
    assert extract_owasp_code("LLM01:2025", "") == "LLM01"
    assert extract_owasp_code("web_llm01", "") == "LLM01"
    assert extract_owasp_code("LLM00", "") == ""  # 非法代碼不收
    assert extract_owasp_code("LLM99", "") == ""
