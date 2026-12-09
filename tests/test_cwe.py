"""CWE e OWASP Top 10 2021 em todas as regras e nos relatórios."""

import json

import pytest

import security_gate as sg

F = sg.Finding


def test_toda_regra_propria_tem_cwe_e_owasp():
    assert set(sg.RULE_INFO) == set(sg.RULE_CWE)
    for rid, (cwe, owasp) in sg.RULE_CWE.items():
        assert sg._cwe_normalizada(cwe) == cwe, rid
        assert owasp in sg.OWASP_2021, rid


def test_toda_regra_de_fluxo_tem_cwe_com_owasp():
    for r in sg.TAINT_RULES:
        cwe = r["metadata"]["cwe"]
        assert cwe and cwe in sg.CWE_OWASP, r["id"]


def test_mesma_cwe_sempre_na_mesma_categoria():
    por_cwe: dict[str, set[str]] = {}
    for cwe, owasp in sg.RULE_CWE.values():
        por_cwe.setdefault(cwe, set()).add(owasp)
    assert {c: o for c, o in por_cwe.items() if len(o) > 1} == {}


@pytest.mark.parametrize(("valor", "esperado"), [
    ("CWE-89: Improper Neutralization of Special Elements", "CWE-89"),
    (["CWE-079: XSS", "CWE-80"], "CWE-79"),
    (89, "CWE-89"),
    ("502", "CWE-502"),
    ("", ""),
    ([], ""),
    ("nada", ""),
])
def test_cwe_normalizada(valor, esperado):
    assert sg._cwe_normalizada(valor) == esperado


@pytest.mark.parametrize(("valor", "esperado"), [
    ("A03:2021 - Injection", "A03:2021"),
    (["A1:2017 - Injection", "A03:2021 - Injection"], "A03:2021"),
    ("A01:2017", ""),
    ("", ""),
])
def test_owasp_normalizada(valor, esperado):
    assert sg._owasp_normalizada(valor) == esperado


@pytest.mark.parametrize(("achado", "cwe", "owasp"), [
    (F("custom", "HIGH", "m", rule="SG004"), "CWE-89", "A03:2021"),
    (F("semgrep", "HIGH", "m", rule="sg-taint-py-ssrf"), "CWE-918", "A10:2021"),
    (F("bandit", "HIGH", "m", rule="B608", cwe="CWE-89"), "CWE-89", "A03:2021"),
    (F("gitleaks", "CRITICAL", "m", rule="generic-api-key"), "CWE-798", "A07:2021"),
    (F("osv-scanner", "HIGH", "m", rule="GHSA-x", package="flask"), "CWE-1395", "A06:2021"),
    (F("semgrep", "LOW", "m", rule="regra-sem-metadado"), "", ""),
])
def test_classificar(achado, cwe, owasp):
    sg.classificar(achado)
    assert (achado.cwe, achado.owasp) == (cwe, owasp)


def test_bandit_e_semgrep_trazem_cwe_dos_metadados():
    semgrep = sg.parse_semgrep_json({"results": [{
        "check_id": "python.lang.security.audit.formatted-sql-query",
        "path": "app.py", "start": {"line": 3},
        "extra": {"severity": "ERROR", "message": "sql",
                  "metadata": {"cwe": ["CWE-89: Improper Neutralization"],
                               "owasp": ["A01:2017 - Injection", "A03:2021 - Injection"]}},
    }]})
    assert (semgrep[0].cwe, semgrep[0].owasp) == ("CWE-89", "A03:2021")


def test_relatorios_mostram_a_classificacao(projeto, tmp_path):
    raiz = projeto({"app.py": "cur.execute(f\"SELECT * FROM u WHERE id = {uid}\")\n"})
    r = sg.run_gate(sg.ScanContext(root=str(raiz)), sg.DEFAULT_FAIL_ON, ["custom"])
    f = next(x for x in r.findings if x.rule == "SG004")
    assert (f.cwe, f.owasp) == ("CWE-89", "A03:2021")
    assert sg.classificacao_texto(f) == "CWE-89 · OWASP A03:2021 Injection"

    assert "SG004<br>CWE-89 · A03:2021" in sg.to_markdown(r)
    dados = json.loads(json.dumps(sg.to_dict(r)))
    assert dados["achados"][0]["cwe"] == "CWE-89"
    html = sg.to_html(r)
    assert 'href="https://cwe.mitre.org/data/definitions/89.html"' in html
    assert "OWASP A03:2021" in html
    assert "[SG004] [CWE-89]" in sg.to_ai_prompt(r)

    regra = next(x for run in sg.to_sarif(r)["runs"] for x in run["tool"]["driver"]["rules"]
                 if x["id"] == "SG004")
    assert "external/cwe/cwe-089" in regra["properties"]["tags"]
    assert "external/owasp/owasp-a03" in regra["properties"]["tags"]
    assert regra["helpUri"] == "https://cwe.mitre.org/data/definitions/89.html"


def test_agrupado_herda_cwe_de_outro_scanner():
    principal = F("custom", "HIGH", "m", "a.py", 1, "SG999")
    outro = F("bandit", "HIGH", "m", "a.py", 1, "B608", cwe="CWE-89", owasp="A03:2021")
    junto = sg._merge([principal, outro])
    assert (junto.cwe, junto.owasp) == ("CWE-89", "A03:2021")


def test_list_rules_mostra_cwe(cli):
    saida = cli("--list-rules").stdout
    assert "SG004" in saida and "CWE-89" in saida and "A03:2021" in saida
    assert "sg-taint-py-ssrf" in saida and "CWE-918" in saida
