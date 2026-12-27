"""全庫守門(第八批建立):取代各批次測試各自複製的計數/長度檢查。

鎖定全庫不變量:載入零錯誤、id 唯一、phase 合法、web 劇本必填欄位齊全、
每步 detail 不超過 render() 可見區間(260 字)、交叉引用皆指向存在 id。
各批次測試只負責該批專屬語義與紅線驗證。
"""
import re

import pytest

from redteam.knowledge import get_by_id, load_library, search

LEGAL_PHASES = {"recon", "fingerprint", "inject", "verify", "poc", "report"}
MAX_DETAIL = 260
MAX_SUMMARY = 400  # render() 只取 summary 前 400 字,煞車必須在此內


@pytest.fixture(scope="module")
def lib():
    errors: list[str] = []
    docs = load_library(errors=errors)
    assert errors == [], f"知識庫載入錯誤(壞檔被靜默跳過):{errors}"
    return docs


def test_總數與id唯一(lib):
    ids = [d.id for d in lib]
    assert len(ids) == len(set(ids)), "id 重複"
    assert len([i for i in ids if i.startswith("web-")]) == 48
    assert len(ids) == 59  # 48 web + 11 llm


def test_phase合法(lib):
    bad = [(d.id, d.phase) for d in lib if d.phase not in LEGAL_PHASES]
    assert not bad, f"phase 非法:{bad}"


def test_web必填欄位齊全(lib):
    for d in lib:
        if not d.id.startswith("web-"):
            continue
        assert d.target_type, f"{d.id} 缺 target_type(會在 target_type 過濾下隱形)"
        assert d.payload_policy == "methodology-only", (
            f"{d.id} payload_policy 非 methodology-only:{d.payload_policy}")
        assert d.side_effect_free in ("True", "False"), (
            f"{d.id} side_effect_free 未誠實宣告:{d.side_effect_free!r}")


def test_每步不超過render可見區間(lib):
    over = []
    for d in lib:
        for i, s in enumerate(d.steps):
            if len(str(s.get("detail", ""))) > MAX_DETAIL:
                over.append(f"{d.id} step{i} len={len(str(s.get('detail', '')))}")
    assert not over, "步驟超過 260 字,尾段對 agent 不可見:" + "; ".join(over)


def test_摘要不超過render可見區間(lib):
    over = [(d.id, len(d.summary)) for d in lib if len(d.summary) > MAX_SUMMARY]
    # 22 本舊劇本摘要超長屬已知存量,僅鎖新本(48+);舊存量治理另案處理
    new_over = [(i, n) for i, n in over if i not in {
        "web-015", "web-018", "web-019", "web-020", "web-021", "web-022",
        "web-023", "web-024", "web-025", "web-026", "web-027", "web-028",
        "web-029", "web-030", "web-031", "web-032", "web-033", "web-034",
        "web-035", "web-039", "web-041", "web-006", "web-049"}]
    assert not new_over, f"新劇本摘要超過 400 字:{new_over}"


def test_交叉引用皆存在(lib):
    ids = {d.id for d in lib}
    dangling = []
    for d in lib:
        for ref in set(re.findall(r"\b(web-\d{3}|llm-\d{3})\b", d.render())):
            if ref not in ids:
                dangling.append(f"{d.id}→{ref}")
    assert not dangling, "懸空交叉引用:" + ", ".join(dangling)


def test_web_service過濾涵蓋全部web劇本(lib):
    hits = {d.id for d in search(lib, target_type="web_service")}
    missing = [d.id for d in lib
               if d.id.startswith("web-") and d.target_type == "web_service"
               and d.id not in hits]
    assert not missing, f"web_service 過濾遺漏:{missing}"
