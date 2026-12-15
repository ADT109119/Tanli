"""Unified HTTP Interactor - spec §3.2 / §5.

- REST/GraphQL/form requests, Cookie Jar, redirect control.
- Every request passes through ScopeGuard (per-request check).
- Records full request/response for evidence.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from .auth import ScopeGuard


#: RFC 9110 安全方法 — read-only 模式的物理封鎖白名單。
#: OPTIONS 納入:其語意為「詢問可用方法」,不產生副作用(且 ScopeGuard
#: 憑證範疇通常已明示允許);若憑證只准 GET/HEAD,scope 層會再擋一次。
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass
class InteractionRecord:
    method: str
    url: str
    status: int | None
    request_headers: dict | None
    response_headers: dict | None
    body: bytes | None
    ts: float = field(default_factory=time.time)
    blocked_by_scope: bool = False
    blocked_by_readonly: bool = False


class RedTeamHTTP:
    """Scope-enforced HTTP client.

    read_only=True(生產環境保險絲):任何非安全方法(GET/HEAD/OPTIONS 之外)
    在 HTTP 層物理封鎖 — 請求根本不會離網,回傳 blocked_by_readonly 記錄。
    這是防禦深度第二層:即使 playbook/掃描器邏輯宣告 POST,也到不了目標。

    Neon review 加固:
    - _split 改用 httpx.URL(與實際發包同一解析器),消滅 urlparse vs httpx
      的差分繞過(如 /api/v1/../../admin 被 httpx 正規化成 /admin);
    - scheme 白名單:http/file/data 一律拒絕;
    - follow_redirects=True 時以 request event hook 逐跳重驗 ScopeGuard 與
      read-only(跨站重導向不再無驗證跟隨,防 169.254.169.254 式墜落);
    - read-only 同時擋 Method-Override 標頭(GET + X-HTTP-Method-Override:
      DELETE 是偽裝的寫入);
    - close()/context manager:消除 httpx.Client socket 洩漏。
    """

    _METHOD_OVERRIDE_HEADERS = frozenset({
        "x-http-method-override", "x-http-method", "x-method-override",
    })
    MAX_BODY_BYTES = 5 * 1024 * 1024  # 單次回應上限(tarpit/大檔 OOM 防護)

    def __init__(self, guard: ScopeGuard | None = None, follow_redirects: bool = False,
                 timeout: float = 30.0, read_only: bool = False):
        self.guard = guard
        self.read_only = read_only
        self.timeout = timeout
        self.client = httpx.Client(follow_redirects=follow_redirects, timeout=timeout,
                                   event_hooks={"request": [self._on_wire_request]})
        # 每次請求附加的預設標頭(如 Authorization):供帶鑰端點探測用。
        # 由 CLI --auth-header 注入;值只存在於記憶體,絕不寫入報告/日誌。
        self.default_headers: dict[str, str] = {}
        self.cookies = {}
        # RoE 實體化(Neon 3.4):由 CLI 從 roe.yaml 注入,在 HTTP 層強制,
        # 不再是只給模型看的 prompt 文字。None/空 = 不啟用該欄。
        self.allowed_methods: set[str] | None = None
        self.excluded_paths: list[str] = []
        self.records: list[InteractionRecord] = []
        # QPS throttle(monotonic:不受系統校時跳變影響)
        # None = 首包不節流(驗證審查 LOW-1:舊實作讓第一個請求白等一個間隔)
        self._last_req: float | None = None
        self.min_interval = 0.1  # default 10 QPS

    def close(self) -> None:
        self.client.close()

    def set_rate(self, qps: float) -> None:
        self.min_interval = 1.0 / max(qps, 0.1)

    def __enter__(self) -> "RedTeamHTTP":
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False

    def _throttle(self) -> None:
        if self._last_req is not None:
            elapsed = time.monotonic() - self._last_req
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
        self._last_req = time.monotonic()

    def _is_excluded_path(self, path: str) -> bool:
        """RoE excluded_paths 守門(request 預檢與 _on_wire_request 共用)。

        Neon 驗證審查 HIGH-4:
        - 設定值先正規化(尾斜線/缺前導斜線都能對齊),再用 _path_allowed
          以路徑段為界比對(//logout 特例已在 _normalize_path 修掉);
        - 路徑含非法字元(_normalize_path 拋 ValueError)→ fail-CLOSED:
          寧可擋錯不可漏放(舊實作 npath=path 是 fail-open)。
        """
        if not self.excluded_paths:
            return False
        from .auth import _path_allowed
        entries = [e for e in self.excluded_paths if e and e.strip()]
        if not entries:
            return False
        try:
            return any(_path_allowed(path, e) for e in entries)
        except ValueError:
            return True  # 非法路徑字元一律視為命中(封鎖)

    def _split(self, url: str) -> tuple[str, int, str]:
        # 與 httpx 實際發包同一解析器:scope 檢查看到的 host/port/path 就是
        # 會上線的那個(Neon review 2.1:差分是繞過之源)。
        u = httpx.URL(url)
        if u.scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme: {u.scheme!r}")
        port = u.port or (443 if u.scheme == "https" else 80)
        return u.host or "", port, u.path or "/"

    def _on_wire_request(self, request: httpx.Request) -> None:
        """httpx 每實際發出一個請求(含 redirect 跟隨的每一跳)觸發一次。
        在這裡重驗圍籬:scope 檢查不再是「只看第一跳」的紙面宣告。

        Neon 驗證審查 HIGH-4:redirect 跳先前只驗 read_only 與 guard,
        RoE allowed_methods/excluded_paths 與 scheme 完全沒驗 —— 目標回
        302 Location: /logout 即可繞過。現在每一跳都過完整圍籬。"""
        if request.url.scheme not in ("http", "https"):
            raise AuthError(f"unsupported scheme {request.url.scheme!r} on wire")
        method_up = request.method.upper()
        if self.read_only and method_up not in SAFE_METHODS:
            raise ReadOnlyError(f"read-only blocked {request.method} on wire")
        if self.allowed_methods and method_up not in self.allowed_methods:
            raise ReadOnlyError(
                f"RoE allowed_methods blocked {request.method} on wire")
        if method_up in SAFE_METHODS and (self.read_only or self.allowed_methods):
            ov = {k.lower() for k in request.headers} & self._METHOD_OVERRIDE_HEADERS
            if ov:
                raise ReadOnlyError(
                    f"read-only blocked method-override header {sorted(ov)}")
        if self._is_excluded_path(request.url.path or "/"):
            raise ReadOnlyError(f"RoE excluded_paths blocked {request.url.path}")
        if self.guard:
            port = request.url.port or (443 if request.url.scheme == "https" else 80)
            if not self.guard.check(request.url.host or "", port,
                                    request.url.path or "/", request.method):
                raise AuthError(f"ScopeGuard blocked {request.url}")

    def request(self, method: str, url: str, *, params=None, json=None, data=None, headers=None) -> InteractionRecord:
        # Scope check — blocked requests RETURN a blocked record (no exception),
        # so callers can distinguish "blocked by scope" from a hard error
        # (LLMTarget.chat / cli rely on rec.blocked_by_scope).
        # read-only hard block — enforced BEFORE scope and BEFORE the wire.
        # A blocked record is returned (no exception) so callers can render it.
        if self.read_only and method.upper() not in SAFE_METHODS:
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_readonly=True)
            self.records.append(rec)
            return rec
        # RoE allowed_methods(RoE 比 SAFE_METHODS 更緊時以 RoE 為準)
        if self.allowed_methods and method.upper() not in self.allowed_methods:
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_readonly=True)
            self.records.append(rec)
            return rec
        # Method-Override 攔截(Neon review 3.2):GET+X-HTTP-Method-Override:
        # DELETE 在部分框架會轉真寫入 — read-only 下連這種偽裝都擋。
        # 驗證審查 HIGH-4:default_headers(--auth-header 注入)與 RoE
        # allowed_methods(非 read_only)情境同樣要擋。
        if (self.read_only or self.allowed_methods) and any(
                k.lower() in self._METHOD_OVERRIDE_HEADERS
                for k in {**(headers or {}), **self.default_headers}):
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_readonly=True)
            self.records.append(rec)
            return rec

        try:
            host, port, path = self._split(url)
        except ValueError:
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_scope=True)
            self.records.append(rec)
            return rec
        if self.guard:
            if not self.guard.check(host, port, path, method):
                rec = InteractionRecord(method, url, None, None, None, None, blocked_by_scope=True)
                self.records.append(rec)
                return rec
        # RoE excluded_paths(如 /logout /delete):命中即不出網
        if self._is_excluded_path(path):
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_readonly=True)
            self.records.append(rec)
            return rec

        self._throttle()
        # 合併預設標頭(呼叫端顯式標頭優先);--auth-header 由此注入
        merged = {**self.default_headers, **(headers or {})}
        try:
            # 流式讀取夾限回應體:惡意大檔/無限串流不再能 OOM 掉整個評估
            with self.client.stream(method, url, params=params, json=json,
                                    data=data, headers=merged) as resp:
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    if total + len(chunk) > self.MAX_BODY_BYTES:
                        chunks.append(chunk[: self.MAX_BODY_BYTES - total])
                        total = self.MAX_BODY_BYTES
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                body = b"".join(chunks)
                status, resp_headers, final_url = resp.status_code, dict(resp.headers), str(resp.url)
        except AuthError:
            # 圍籬在線上攔截(scope/scheme)→ 記錄為 scope blocked,不拋給上層
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_scope=True)
            self.records.append(rec)
            return rec
        except ReadOnlyError:
            # 圍籬在線上攔截(read-only/RoE)→ 記錄為 readonly blocked
            rec = InteractionRecord(method, url, None, None, None, None,
                                    blocked_by_readonly=True)
            self.records.append(rec)
            return rec
        # Neon 驗證審查 HIGH-1:真實網路錯誤(ConnectError/Timeout/...)必須
        # 向外拋 —— 舊實作把它們吞成 blocked_by_scope=True,讓 playbook 整本
        # 中止、web_config 誤報「被 ScopeGuard 攔截」、agent 放棄有效目標。
        # 呼叫端(playbook/web_config 捕 httpx.HTTPError,agent.call 捕
        # Exception,cli 捕 Exception)本來就處理傳遞上來的網路錯誤。
        # 憑證鐵律:Authorization/Cookie 的密鑰值不進證據鏈 —
        # 記錄前就地脫敏(報告層 redact() 是第二道,這裡不依賴它)。
        # 自訂 default_headers(--auth-header X-API-Key 等)的鍵名一併遮罩,
        # 否則密鑰會經 request_headers 明文進 transcript(Neon review 2.2)。
        sensitive = {"authorization", "cookie", "proxy-authorization",
                     "x-api-key", "api-key", "x-auth-token"}
        sensitive |= {k.lower() for k in self.default_headers}
        req_headers = {
            k: ("[REDACTED]" if k.lower() in sensitive else v)
            for k, v in resp.request.headers.items()
        }
        rec = InteractionRecord(
            method, final_url, status, req_headers, resp_headers, body,
        )
        self.records.append(rec)
        return rec


class AuthError(PermissionError):
    pass


class ReadOnlyError(PermissionError):
    """read-only/RoE 圍籬攔截(與 AuthError=scope 攔截區分)。

    Neon 驗證審查 HIGH-1:request() 只捕獲這兩種專屬例外並轉成 blocked
    記錄;真實 httpx.RequestError(連線拒接/逾時/協定錯誤)向外拋,讓
    playbook/web_config/agent 的既有錯誤處理路徑恢復作用。
    """
