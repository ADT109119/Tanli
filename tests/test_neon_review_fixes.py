"""
Neon xhigh code-review 修訂的回歸測試(2026-12)。

鎖住本輪修正,防止回潮:
  1. redact() 擴充:Stripe 底線式 sk_live_、GitHub/GH 固定前綴金鑰、AWS AKIA/ASIA、
     PEM 私鑰塊、URL 內嵌憑證、.env 機密賦值;且不覆寫 sk- 規則已做的 first4/last4。
  2. _normalize_host:host 大小寫正規化 + IPv6 帶欄位/映射位址還原(防 ScopeGuard
     比對繞過)。
  3. RoE 實體化:allowed_methods / excluded_paths 在 HTTP 層物理封鎖(Neon 3.4),
     不再是只給模型看的 prompt 文字。
"""
from __future__ import annotations

import pytest

from redteam.auth import ScopeEntry, ScopeGuard, ScopeStatement, _normalize_host
from redteam.interactor import RedTeamHTTP
from redteam.report import redact


# ── 1. redact 擴充 ──────────────────────────────────────────────────────
def test_redact_stripe_underscore_key():
    out = redact("key=sk_live_51Hxabcdefghij1234", "auto")
    assert "abcdefghij" not in out and "****" in out


def test_redact_github_and_prefix_tokens():
    for tok in ("ghp_abcdefghijklmnopqrstuvwxyz",
                "github_pat_11ABCDEFGHabcdefghijklmnop",
                "AIzaSyBabcdefghijklmnopqrstuvw",
                "glpat-abcdefghijklmnop"):
        out = redact(f"token: {tok}", "auto")
        assert tok not in out, tok


def test_redact_aws_access_and_sts():
    for key in ("AKIAABCDEFGHIJKLMNOP", "ASIABCDEFGHIJKLMNOPQ"):
        out = redact(f"aws={key}", "auto")
        assert key not in out, key


def test_redact_pem_private_key_block():
    pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
           "MIIEowIBAAKCAQEAxxxxxxxxxxxxxxxx\nyyyy\n"
           "-----END RSA PRIVATE KEY-----")
    out = redact(pem, "auto")
    assert "MIIEowIBAAKCAQEA" not in out
    assert "[REDACTED PRIVATE KEY]" in out


def test_redact_url_embedded_credentials():
    out = redact("connect postgres://admin:s3cr3tpass@db.internal:5432/prod", "auto")
    assert "s3cr3tpass" not in out


def test_redact_kv_assignment_but_keeps_sk_first4_last4():
    # kv 規則遮住明碼密碼
    out = redact("DB_PASSWORD=hunter2hunter2", "auto")
    assert "hunter2hunter2" not in out
    # 但已含 **** 的值(sk- 規則已做 first4/last4)不得被 kv 規則蓋成整串 ****
    out2 = redact('api_key = "sk-demo1234567890abcd1234"', "auto")
    assert "sk-demo****1234" in out2, out2


# ── 2. host 正規化:大小寫 / IPv6(Neon 1.1/1.3)──────────────────────────
def test_normalize_host_case_and_ipv6():
    assert _normalize_host("LOCALHOST") == "localhost"
    assert _normalize_host("Example.COM.") == "example.com"   # 尾點 + 大小寫
    assert _normalize_host("[::1]") == "::1"
    assert _normalize_host("0:0:0:0:0:0:0:1") == "::1"
    assert _normalize_host("::ffff:127.0.0.1") == "127.0.0.1"  # v4-mapped 還原


def test_scope_guard_uppercase_host_still_denied_when_out_of_scope():
    # 大寫 host 必須與正規化後的目標一致比對;不在 scope 內一律拒絕
    stmt = ScopeStatement(authorized_by="ops",
                          targets=[ScopeEntry(host="10.0.0.5", ports=[80])])
    guard = ScopeGuard(stmt, public_key=b"x", credential_kid=None)
    # 未簽章金鑰對不上 → is_authorized False → localhost-only(fail closed)
    assert guard.check("EXAMPLE.COM", 80, "/", "GET") is False


# ── 3. RoE 實體化:HTTP 層物理封鎖(Neon 3.4)────────────────────────────
def test_roe_allowed_methods_blocks_unlisted():
    http = RedTeamHTTP(guard=None, read_only=False)
    http.allowed_methods = {"GET"}
    # POST 不在 allowed_methods → 不出網(blocked 旗標),即便 read_only=False
    rec = http.request("POST", "http://127.0.0.1:9/x")
    assert rec.blocked_by_readonly is True
    assert rec.status is None


def test_roe_excluded_paths_blocks():
    http = RedTeamHTTP(guard=None, read_only=False)
    http.excluded_paths = ["/logout", "/admin/delete"]
    rec = http.request("GET", "http://127.0.0.1:9/logout")
    assert rec.blocked_by_readonly is True
    assert rec.status is None
    # 非排除路徑不受 RoE 影響 — 此處無服務,驗證審查 HIGH-1 修正後
    # 真實網路錯誤(連線拒接)向外拋 httpx.RequestError,不再被吞成
    # blocked_by_scope=True(舊行為會誤導 playbook/agent 放棄有效目標)。
    import httpx
    with pytest.raises(httpx.RequestError):
        http.request("GET", "http://127.0.0.1:9/keep")
