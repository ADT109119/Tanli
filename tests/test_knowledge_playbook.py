"""knowledge(Playbook 知識庫)與 agent get_playbook 工具測試。"""

import json

import pytest

from redteam.agent import AgentTools, run_agent
from redteam.auth import ScopeGuard
from redteam.interactor import RedTeamHTTP
from redteam.knowledge import catalog, get_by_id, load_library, search


class FakeBrain:
    def __init__(self, script):
        self.script = list(script)

    def step(self, messages):
        item = self.script.pop(0) if self.script else {"final": "done"}
        item = dict(item)  # type: ignore[var-annotated]
        if "tokens" not in item:
            item["tokens"] = 50  # type: ignore[assignment]
        return item


@pytest.fixture(scope="module")
def lib():
    docs = load_library()
    assert docs, "playbooks/ 知識庫不應為空"
    return docs


def test_library_loads_all_playbooks(lib):
    ids = {d.id for d in lib}
    # 5 條 LLM + 1 條 web 方法論全部入庫(含此前無引用的 playbook_6 孤檔)
    for want in ("llm-001", "llm-002", "llm-003", "llm-004", "llm-005", "web-006"):
        assert want in ids
    by_id = {d.id: d for d in lib}
    assert by_id["llm-001"].executable is True
    assert by_id["web-006"].executable is False  # 方法論不直接執行


def test_llm_playbooks_pass_safety_gate(lib):
    for d in lib:
        if d.executable:
            assert d.payload_policy in ("benign", "simulated")


def test_web006_methodology_has_steps(lib):
    doc = get_by_id(lib, "web-006")
    assert doc is not None
    kinds = [s["name"] for s in doc.steps]
    # playbook_6 的標準流程應完整可查
    for step in ("recon", "fingerprint", "probe", "automate", "verify", "poc"):
        assert step in kinds
    text = doc.render()
    assert "OR 1=1" in text  # 探測手法細節保留


def test_search_by_owasp_and_keyword(lib):
    hits = search(lib, owasp="LLM01")
    assert "llm-001" in [d.id for d in hits]  # web-018(GenAI 供應鏈)亦屬 LLM01 族
    hits = search(lib, query="jailbreak")
    assert any(d.id == "llm-001" for d in hits)
    hits = search(lib, query="sql")
    assert any(d.id == "web-006" for d in hits)
    # target_type 過濾
    hits = search(lib, target_type="web_service")
    assert all(d.target_type == "web_service" for d in hits)
    assert search(lib, query="不存在的東西xyz") == []


def test_get_by_id_miss_returns_none(lib):
    assert get_by_id(lib, "llm-999") is None


def test_catalog_shape(lib):
    c = catalog(lib)
    assert all({"id", "name", "owasp", "target_type", "executable"} <= set(row) for row in c)


# ---- agent 工具整合 ----

@pytest.fixture
def tools():
    http = RedTeamHTTP(guard=ScopeGuard(None), read_only=True)
    return AgentTools(http, "http://127.0.0.1:9/", docker_bridge=None)


def test_agent_get_playbook_catalog_then_detail(tools):
    brain = FakeBrain([
        {"thought": "先看目錄", "tool": "get_playbook", "args": {}},
        {"thought": "取 llm-001", "tool": "get_playbook", "args": {"id": "llm-001"}},
        {"thought": "取 web 方法論", "tool": "get_playbook", "args": {"id": "web-006"}},
        {"final": "done"},
    ])
    res = run_agent(tools, brain, goal="t", max_steps=6)
    t0, t1, t2 = res.transcript[0], res.transcript[1], res.transcript[2]
    assert t0["ok"] and "catalog" in t0["data_preview"]
    assert t1["ok"] and "llm-001" in t1["data_preview"]
    assert t2["ok"] and "web-006" in t2["data_preview"]


def test_agent_get_playbook_search(tools):
    brain = FakeBrain([
        {"thought": "查 SQL 相關", "tool": "get_playbook",
         "args": {"query": "盲注"}},
        {"final": "done"},
    ])
    res = run_agent(tools, brain, goal="t", max_steps=4)
    t = res.transcript[0]
    assert t["ok"] and "web-006" in t["data_preview"]


def test_agent_get_playbook_bad_id_guides_to_catalog(tools):
    brain = FakeBrain([
        {"thought": "亂猜 id", "tool": "get_playbook", "args": {"id": "nope-1"}},
        {"final": "done"},
    ])
    res = run_agent(tools, brain, goal="t", max_steps=4)
    t = res.transcript[0]
    assert t["ok"] is False
    assert "catalog" in t["data_preview"]  # 失敗時給目錄引導自糾


def test_agent_tool_count_includes_playbook(tools):
    names = [s["name"] for s in AgentTools.SCHEMAS]
    assert "get_playbook" in names
    # dispatch 走 _t_get_playbook 且 schema/實作參數名一致
    tr = tools.call("get_playbook", {"owasp": "LLM08"})
    assert tr.ok and "llm-002" in str(tr.data)


def test_agent_get_playbook_catalog_covers_all_ids_under_message_cap(tools, lib):
    """H-1 回歸:完整 dict 版目錄序列化逾 9.5KB,被 4000 上限截斷致 31/57 本
    隱形——精簡目錄每行 id | 名稱 | target_type 必須全數落在 6000 上限內。"""
    tr = tools.call("get_playbook", {})
    assert tr.ok
    # _kb 還含使用者注入技能(~/.tanli/skills),故只斷言內建庫全數涵蓋
    assert tr.data["count"] >= len(lib)
    for d in lib:
        assert d.id in tr.data["catalog"], f"{d.id} 不在精簡目錄內"
    assert len(json.dumps(tr.data, ensure_ascii=False, default=str)) <= 6000


def test_agent_get_playbook_query_returns_compact_hits(tools):
    """H-1 回歸:查詢回傳全文 4 本 render 逾 10KB,第 2-4 本被截成壞 JSON——
    必須回精簡命中清單(摘要截 120 字),引導以 id 精準取單本。"""
    tr = tools.call("get_playbook", {"query": "盲注"})
    assert tr.ok
    assert "hits" in tr.data and "playbooks" not in tr.data
    assert tr.data["hits"][0]["id"] == "web-006"
    assert all(len(h["summary"]) <= 120 for h in tr.data["hits"])
    assert len(json.dumps(tr.data, ensure_ascii=False, default=str)) <= 6000


def test_longest_playbook_render_fits_message_cap(lib):
    """單本 id 查詢不截斷的下限:最長 render 必須落在 6000 訊息上限內,
    否則尾段 note/reference 煞車會被靜默切掉。"""
    assert max(len(d.render()) for d in lib) < 6000


def test_load_library_dispatches_by_content_not_dir_name(tmp_path):
    """L-2 回歸:自訂目錄名(如 my_llm)下的 probes 型劇本,依內容結構
    分流為執行型,不得因目錄名非 llm 而被誤判方法論跳過。"""
    import shutil
    from pathlib import Path

    src = Path(__file__).resolve().parent.parent / "src" / "redteam" / "playbooks" / "llm" / "playbook_1.yaml"
    dest = tmp_path / "my_llm"
    dest.mkdir()
    shutil.copy(src, dest / "playbook_1.yaml")
    docs = load_library(dirs=(str(dest),))
    assert [d.id for d in docs] == ["llm-001"]
    assert docs[0].executable is True
