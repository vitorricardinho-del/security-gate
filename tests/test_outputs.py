"""Relatórios: JSON, Markdown, prompt para IA, SARIF e HTML."""

import json

import pytest

import security_gate as sg

F = sg.Finding


@pytest.fixture
def resultado(tmp_path):
    (tmp_path / "pasta com espaço").mkdir()
    (tmp_path / "pasta com espaço" / "ação.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
    achados = [
        F("custom", "CRITICAL", "Chave de API no código", "pasta com espaço/ação.py", 2, "SG011", "Revogue."),
        F("custom", "MEDIUM", "Chave de API no código", "pasta com espaço/ação.py", 1, "SG011"),
        F("pip-audit", "HIGH", "flask: PYSEC-1", "(ambiente)", 0, "PYSEC-1"),
        F("bandit", "LOW", '<script>alert("x")</script> "onmouseover=alert(1)', "app.py", 0, "B999"),
    ]
    r = sg.GateResult(findings=sorted(achados, key=sg._sort_key), ran=["custom", "pip-audit", "bandit"],
                      target=str(tmp_path), fail_on=sg.DEFAULT_FAIL_ON,
                      timestamp="2026-01-02T03:04:05", total_seconds=1.5)
    r.passed = sg.apply_policy(r.findings, r.fail_on)
    return r


def test_json(resultado):
    d = json.loads(json.dumps(sg.to_dict(resultado), ensure_ascii=False))
    assert d["resultado"] == "REPROVOU" and d["contagem"]["CRITICAL"] == 1
    assert len(d["achados"]) == 4 and d["versao_gate"] == sg.__version__


def test_markdown_escapa_barra_vertical(resultado):
    resultado.findings[0].message = "a | b"
    md = sg.to_markdown(resultado)
    assert "✘ REPROVOU" in md and "a \\| b" in md


def test_prompt_ia(resultado):
    p = sg.to_ai_prompt(resultado, "python security_gate.py . --changed HEAD")
    assert "PROBLEMAS BLOQUEANTES (2)" in p and "Dica: Revogue." in p
    assert "--changed HEAD" in p


def test_prompt_ia_quando_passa():
    r = sg.GateResult(passed=True, fail_on=sg.DEFAULT_FAIL_ON, findings=[F("x", "LOW", "l")])
    assert "PASSOU" in sg.to_ai_prompt(r)


def test_sarif_estrutura(resultado):
    s = json.loads(json.dumps(sg.to_sarif(resultado)))
    assert s["version"] == "2.1.0" and s["$schema"].endswith("sarif-2.1.0.json")
    nomes = [run["tool"]["driver"]["name"] for run in s["runs"]]
    assert nomes == ["security-gate/bandit", "security-gate/custom", "security-gate/pip-audit"]
    for run in s["runs"]:
        assert run["originalUriBaseIds"]["%SRCROOT%"]["uri"].startswith("file:")
        for res in run["results"]:
            assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
            assert res["level"] in {"error", "warning", "note"}
            assert res["partialFingerprints"]["securityGate/v1"]


def test_sarif_regra_fica_com_a_maior_gravidade(resultado):
    custom = next(r for r in sg.to_sarif(resultado)["runs"] if r["tool"]["driver"]["name"].endswith("custom"))
    (regra,) = custom["tool"]["driver"]["rules"]
    assert regra["properties"]["security-severity"] == "9.5"
    assert regra["defaultConfiguration"]["level"] == "error"


def test_sarif_caminhos_e_locais(resultado):
    runs = {r["tool"]["driver"]["name"]: r for r in sg.to_sarif(resultado)["runs"]}
    loc = runs["security-gate/custom"]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "pasta%20com%20espa%C3%A7o/a%C3%A7%C3%A3o.py"
    assert "locations" not in runs["security-gate/pip-audit"]["results"][0]
    assert "region" not in runs["security-gate/bandit"]["results"][0]["locations"][0]["physicalLocation"]


def test_sarif_vazio_continua_valido():
    s = sg.to_sarif(sg.GateResult(target="."))
    assert len(s["runs"]) == 1 and s["runs"][0]["results"] == []


def test_html_nao_executa_texto_dos_achados(resultado):
    pagina = sg.to_html(resultado)
    assert "<script>alert" not in pagina
    assert "&lt;script&gt;alert" in pagina
    assert 'onmouseover=alert(1)"' not in pagina


def test_html_conteudo(resultado):
    pagina = sg.to_html(resultado)
    assert pagina.startswith("<!DOCTYPE html>")
    assert "REPROVOU" in pagina and "02/01/2026 03:04" in pagina
    assert pagina.count('class="brow"') == 5 and pagina.count('class="f"') == 4
    assert "http://" not in pagina and "https://" not in pagina   # nada carregado de fora


def test_html_sem_achados():
    r = sg.GateResult(target=".", ran=["custom"], fail_on=sg.DEFAULT_FAIL_ON, timestamp="x")
    pagina = sg.to_html(r)
    assert "PASSOU" in pagina and "Nenhum achado" in pagina
