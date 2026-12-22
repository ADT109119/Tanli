"""Regression tests for post-v0.0.8 audit hardening fixes.

Covers:
  1. Unified Docker container hardening (CONTAINER_HARDENING) in DockerSandbox
     and consistent --memory / --cpus resource caps across all ScannerBridge jobs.
  2. Workspace disk protection: write_note() and save_memory() enforce 0o600
     permissions and redact secrets by default; read_tool_output() path fence
     uses Path.is_relative_to() to block traversal and sibling-prefix escapes.
  3. Bilingual unlogged-finding watchdog in run_agent() (English + Chinese).
  4. README.md and docs/README.zh-TW.md default scope synced with auth.py
     (loopback-only, no example.com).
"""
from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from redteam.agent import AgentTools, run_agent
from redteam.interactor import RedTeamHTTP
from redteam.sandbox import CONTAINER_HARDENING, DockerSandbox
from redteam.scanners import HARDENING, ScannerBridge
from redteam.workspace import Workspace


# ── 1. Container hardening & resource cap unification ──────────────────────
def test_hardening_constant_shared():
    assert HARDENING is CONTAINER_HARDENING
    assert "--cap-drop" in CONTAINER_HARDENING and "ALL" in CONTAINER_HARDENING
    assert "no-new-privileges:true" in CONTAINER_HARDENING
    assert "--pids-limit" in CONTAINER_HARDENING


def test_docker_sandbox_run_applies_hardening():
    sbx = DockerSandbox(mem="256m", cpu=0.5, network="tanli-net")
    captured: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        captured.append(list(cmd))
        m = MagicMock()
        m.returncode = 0
        m.stdout = "ok"
        m.stderr = ""
        return m

    with patch("redteam.sandbox.subprocess.run", side_effect=fake_run):
        res = sbx.run(["echo", "hi"])
    assert res.exit_code == 0
    cmd = captured[0]
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "no-new-privileges:true" in cmd
    assert "--pids-limit" in cmd
    assert "--memory" in cmd and "256m" in cmd
    assert "--cpus" in cmd and "0.5" in cmd


def test_docker_sandbox_run_async_applies_hardening():
    sbx = DockerSandbox(mem="512m", cpu=1.5, network="tanli-net")
    captured: list[tuple[str, ...]] = []

    async def fake_exec(*args, **kwargs):
        captured.append(args)
        proc = MagicMock()
        proc.returncode = 0
        proc.communicate = AsyncMock(return_value=(b"ok", b""))
        return proc

    with patch("redteam.sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
        res = asyncio.run(sbx.run_async(["echo", "hi"]))
    assert res.status == "completed"
    cmd = list(captured[0])
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "no-new-privileges:true" in cmd
    assert "--pids-limit" in cmd
    assert "--memory" in cmd and "512m" in cmd
    assert "--cpus" in cmd and "1.5" in cmd


@pytest.mark.parametrize("scanner,expected_mem", [
    ("nuclei", "768m"),
    ("sqlmap", "768m"),
    ("zap", "2g"),
])
def test_scanner_bridge_passes_memory_and_cpus_for_all_scanners(scanner, expected_mem, tmp_path, monkeypatch):
    monkeypatch.setenv("REDTEAM_NUCLEI_TEMPLATES", str(tmp_path / "tpl"))
    monkeypatch.setenv("REDTEAM_ZAP_WRK", str(tmp_path / "zap"))
    sbx = DockerSandbox(mem="768m", cpu=1.25)
    bridge = ScannerBridge(sandbox=sbx)

    if scanner == "nuclei":
        job = bridge.nuclei_runner("http://127.0.0.1:8080")
    elif scanner == "sqlmap":
        job = bridge.sqlmap_runner("http://127.0.0.1:8080/?id=1")
    else:
        job = bridge.zap_api_scan("http://127.0.0.1:8080")

    captured: list[tuple[str, ...]] = []

    async def fake_exec(*args, **kwargs):
        captured.append(args)
        proc = MagicMock()
        proc.returncode = 0
        proc.communicate = AsyncMock(return_value=(b"", b""))
        return proc

    with patch("redteam.scanners.asyncio.create_subprocess_exec", side_effect=fake_exec):
        asyncio.run(bridge.start(job))

    cmd = list(captured[0])
    assert "--memory" in cmd
    assert cmd[cmd.index("--memory") + 1] == expected_mem
    assert "--cpus" in cmd
    assert cmd[cmd.index("--cpus") + 1] == "1.25"
    # Ensure ZAP does not emit duplicate --memory flags
    assert cmd.count("--memory") == 1


# ── 2. Workspace disk protection & path fence ────────────────────────────
def test_workspace_write_note_redacts_and_sets_0600(tmp_path):
    ws = Workspace.open("http://127.0.0.1:8000", base=tmp_path, redact=True)
    secret = "sk-proj-secret1234567890abcd"
    note_path = Path(ws.write_note("leaks", f"Observed key: {secret}\nDB_PASSWORD=supersecretpass"))
    content = note_path.read_text(encoding="utf-8")
    assert secret not in content
    assert "supersecretpass" not in content
    if os.name == "posix":
        mode = stat.S_IMODE(note_path.stat().st_mode)
        assert mode == 0o600


def test_workspace_save_memory_redacts_and_sets_0600(tmp_path):
    ws = Workspace.open("http://127.0.0.1:8000", base=tmp_path, redact=True)
    ws.append_session(
        findings=[{"title": "Leaked https://admin:s3cr3tpass@internal.local", "severity": "high"}],
        probes=[],
        lessons=["Found token ghp_1234567890abcdef123456"],
        summary="OPENAI_API_KEY=sk-proj-secret1234567890abcd",
    )
    mem_path = ws.root / "memory.json"
    raw = mem_path.read_text(encoding="utf-8")
    parsed = json.loads(raw)  # Must remain valid JSON
    assert "s3cr3tpass" not in raw
    assert "ghp_1234567890abcdef123456" not in raw
    assert "sk-proj-secret1234567890abcd" not in raw
    assert parsed["sessions"] == 1
    if os.name == "posix":
        mode = stat.S_IMODE(mem_path.stat().st_mode)
        assert mode == 0o600


def test_workspace_redact_false_preserves_raw_note_and_memory(tmp_path):
    ws = Workspace.open("http://127.0.0.1:8000", base=tmp_path, redact=False)
    secret = "sk-proj-secret1234567890abcd"
    note_path = Path(ws.write_note("raw", secret))
    assert secret in note_path.read_text(encoding="utf-8")
    ws.append_session([], [], [], secret)
    assert secret in (ws.root / "memory.json").read_text(encoding="utf-8")


def test_workspace_read_tool_output_blocks_sibling_prefix(tmp_path):
    ws = Workspace.open("http://127.0.0.1:8000", base=tmp_path)
    sibling = ws.root / "tool-outputs-evil"
    sibling.mkdir()
    evil = sibling / "secret.txt"
    evil.write_text("do not read", encoding="utf-8")
    with pytest.raises(ValueError):
        ws.read_tool_output(str(evil))


# ── 3. Bilingual unlogged-finding watchdog ───────────────────────────────
def test_agent_watchdog_triggers_on_english_thought():
    seen_messages: list[str] = []

    class _EnglishBrain:
        def __init__(self):
            self.n = 0

        def step(self, messages):
            self.n += 1
            seen_messages.append(messages[-1]["content"])
            if self.n == 1:
                return {
                    "thought": "Critical finding: successfully extracted admin credentials from /debug.",
                    "tool": "scratchpad",
                    "args": {"op": "get"},
                }
            return {"thought": "done", "tool": "finish", "args": {"summary": "ok"}}

    http = RedTeamHTTP(guard=None, read_only=True)
    try:
        tools = AgentTools(http, "http://127.0.0.1:9")
        run_agent(tools, _EnglishBrain(), goal="audit", max_steps=4)
    finally:
        http.close()

    assert any("尚未 add_finding" in m for m in seen_messages)


# ── 4. README default scope sync ─────────────────────────────────────────
@pytest.mark.parametrize("rel_path", ["README.md", "docs/README.zh-TW.md"])
def test_readme_default_scope_excludes_example_com(rel_path):
    repo_root = Path(__file__).resolve().parent.parent
    text = (repo_root / rel_path).read_text(encoding="utf-8")
    assert "example.com" not in text
