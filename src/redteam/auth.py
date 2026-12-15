"""Authorization - JWS (Ed25519) signed credentials + Scope Statement enforcement.

Implements spec §5.1 / §5.1.1:
- Signed credential = JWS containing Scope Statement + expiry.
- ScopeGuard programmatically verifies each request against declared scope.
- CRL (revoked list) + key rotation support.
- Unauthenticated state => localhost-only default.
"""

from __future__ import annotations

import ipaddress
import os
import posixpath
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import jwt

# localhost-only 兜底僅允許 loopback。example.com 是真實公網網域,
# 絕不可列入(Neon review 2.1:無憑證狀態下它曾允許對外發包)。
LOCALHOST_ONLY = {"127.0.0.0/8", "::1/128", "localhost"}


def _normalize_host(host: str) -> str:
    """大小寫/尾點/IPv6 正規化:0:0:0:0:0:0:0:1 與 ::1 同一身,::ffff:127.0.0.1 還原 v4。"""
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return ip.compressed
    except ValueError:
        return h


def _normalize_path(path: str) -> str:
    """百分比解碼 + POSIX 正規化:消滅 /api/v1/../../admin 與 %2e%2e 穿越。
    非法字元(反斜線/NUL)直接 raise 讓上層拒絕。

    Neon 驗證審查 HIGH-4:posixpath.normpath 保留 POSIX 雙斜線特例
    ("//logout" → "//logout"),而 Nginx/Apache/Flask/Express 皆把 //logout
    路由至 /logout → excluded_paths 被繞過。正規化後強制收斂前導斜線。
    """
    decoded = unquote(path or "/")
    if "\\" in decoded or "\x00" in decoded:
        raise ValueError("illegal path characters")
    norm = posixpath.normpath(decoded)
    norm = "/" + norm.lstrip("/")  # 消滅 // 特例(//logout → /logout)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _path_allowed(req_path: str, allowed_prefix: str) -> bool:
    """前綴比對以路徑段為界:/api 不再誤放 /api-admin(Neon review 2.1)。"""
    p = _normalize_path(req_path)
    ap = _normalize_path(allowed_prefix)
    if ap == "/":
        return True
    ap_clean = ap.rstrip("/")
    return p == ap_clean or p.startswith(ap_clean + "/")


def _load_revoked_kids() -> set[str]:
    """CRL from REDTEAM_REVOKED_KIDS (comma-separated kid values)."""
    raw = os.environ.get("REDTEAM_REVOKED_KIDS", "")
    return {k.strip() for k in raw.split(",") if k.strip()}


@dataclass
class ScopeEntry:
    host: str
    cidr: str | None = None
    ports: list[int] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)
    window: str | None = None  # "startZ/endZ"
    contact: str | None = None

    def _in_window(self) -> bool:
        # fail-closed(Neon review 3.1):空 window = 不限制;非空但缺 "/" 或
        # 缺明確時區(裸時間戳會吃本機時區,跨時區授權窗會偏移)一律拒絕。
        if self.window is None or self.window == "":
            return True
        if not isinstance(self.window, str) or "/" not in self.window:
            return False
        start, end = self.window.split("/", 1)
        now = time.time()
        try:
            from datetime import datetime

            ds = datetime.fromisoformat(start.strip().replace("Z", "+00:00"))
            de = datetime.fromisoformat(end.strip().replace("Z", "+00:00"))
            if ds.tzinfo is None or de.tzinfo is None:
                return False  # 強制明確時區
            return ds.timestamp() <= now <= de.timestamp()
        except Exception:
            return False

    def allows(self, host: str, port: int, path: str, method: str) -> bool:
        if not self._in_window():
            return False
        h = _normalize_host(host)
        if not h:
            return False  # 空 host(非法 URL)絕不放行
        target_h = _normalize_host(self.host)
        if self.cidr and self._host_in_cidr(h):
            pass
        elif not target_h or target_h != h:
            return False
        if self.ports and port not in self.ports:
            return False
        try:
            if self.paths and not any(_path_allowed(path, p) for p in self.paths):
                return False
        except ValueError:
            return False
        if self.methods and method.upper() not in [m.upper() for m in self.methods]:
            return False
        return True

    def _host_in_cidr(self, host: str) -> bool:
        try:
            ip = ipaddress.ip_address(_normalize_host(host))
            return ip in ipaddress.ip_network(self.cidr)
        except Exception:
            return False


@dataclass
class ScopeStatement:
    authorized_by: str
    targets: list[ScopeEntry]
    production: bool = False
    allowed_out_of_band: list[str] = field(default_factory=list)


class ScopeGuard:
    """Enforces scope on every outbound request. Spec §5.1."""

    def __init__(self, statement: ScopeStatement | None, public_key: str | bytes | None = None,
                 credential_kid: str | None = None):
        self.statement = statement
        self.public_key = public_key
        self.credential_kid = credential_kid  # kid of the loaded credential
        self.revoked: set[str] = _load_revoked_kids()  # CRL: revoked kid values

    def is_authorized(self) -> bool:
        if self.statement is None or self.public_key is None:
            return False
        # Revoked credential (CRL hit) => treated as unauthenticated.
        return not self.is_revoked()

    def is_revoked(self) -> bool:
        return bool(self.credential_kid and self.credential_kid in self.revoked)

    def check(self, host: str, port: int, path: str, method: str, kid: str | None = None) -> bool:
        """Return True if request is permitted. Programmatic, per-request.

        CRL: the effective kid is the per-request `kid` if given, else the
        loaded credential's kid. A revoked credential degrades to
        localhost-only (fail closed, spec §5.1).
        """
        effective_kid = kid or self.credential_kid
        if effective_kid and effective_kid in self.revoked:
            return self._localhost_only(host)
        if not self.is_authorized():
            # unauthenticated => localhost-only
            return self._localhost_only(host)
        if not self.statement:
            return False
        return any(t.allows(host, port, path, method) for t in self.statement.targets)

    def _localhost_only(self, host: str) -> bool:
        h = _normalize_host(host)
        if h == "localhost":
            return True
        try:
            return ipaddress.ip_address(h).is_loopback
        except Exception:
            return False


def sign_credential(scope: ScopeStatement, private_key_pem: str, kid: str, ttl: int = 86400) -> str:
    """Issue a JWS credential (Ed25519). Spec §5.1.1."""
    now = int(time.time())
    payload = {
        "kid": kid,
        "iss": scope.authorized_by,
        "scope": _scope_to_dict(scope),
        "production": scope.production,
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(payload, private_key_pem, algorithm="EdDSA", headers={"kid": kid})


def credential_kid(token: str) -> str | None:
    """Extract the `kid` header from a JWS credential WITHOUT verifying the
    signature (used only for CRL revocation checks; the payload is untrusted
    until verify_credential runs)."""
    try:
        import base64
        import json

        header_b64 = token.split(".", 1)[0]
        padding = "=" * (-len(header_b64) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_b64 + padding))
        return header.get("kid")
    except Exception:
        return None


def verify_credential(token: str, public_key_pem: str) -> tuple[ScopeStatement, str | None]:
    """Verify JWS and extract ScopeStatement; raises on invalid/expired.

    Returns (statement, kid) — kid comes from the verified payload so CRL
    checks are signature-backed (not just the unverified header).
    """
    # 強制要求 exp/iat/iss(Neon review 2.1):PyJWT 預設允許缺 exp——
    # 未帶到期宣告的已簽憑證會永久有效,違反 §5.1.1 憑證有限期鐵律。
    decoded = jwt.decode(
        token, public_key_pem, algorithms=["EdDSA"],
        options={"require": ["exp", "iat", "iss"]},
    )
    kid = decoded.get("kid") or credential_kid(token)
    statement = ScopeStatement(
        authorized_by=decoded["iss"],
        production=bool(decoded.get("production", False)),
        targets=[ScopeEntry(**t) for t in decoded["scope"]["targets"]],
        allowed_out_of_band=decoded["scope"].get("allowed_out_of_band", []),
    )
    return statement, kid


def _scope_to_dict(s: ScopeStatement) -> dict[str, Any]:
    return {
        "targets": [
            {
                "host": t.host,
                "cidr": t.cidr,
                "ports": t.ports,
                "paths": t.paths,
                "methods": t.methods,
                "window": t.window,
                "contact": t.contact,
            }
            for t in s.targets
        ],
        "allowed_out_of_band": s.allowed_out_of_band,
    }
