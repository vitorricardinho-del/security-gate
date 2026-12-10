"""Dependência explorada de verdade: CISA KEV e EPSS sobem a gravidade."""

import json
from datetime import datetime, timedelta

import pytest

import security_gate as sg

F = sg.Finding
AGORA = datetime(2027, 1, 10, 12, 0, 0)

KEV = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2023-0001"}]}
EPSS = {
    "CVE-2021-44228": ("0.94358", "0.99962"),
    "CVE-2024-1111": ("0.25", "0.96"),
    "CVE-2024-2222": ("0.002", "0.40"),
}


@pytest.fixture
def internet(monkeypatch):
    """Simula as duas APIs e conta as chamadas."""
    chamadas = []

    def _baixar(url):
        chamadas.append(url)
        if url == sg.KEV_URL:
            return KEV
        assert url.startswith(sg.EPSS_URL + "?cve=")
        pedidos = url.split("=", 1)[1].split(",")
        return {"data": [{"cve": c, "epss": EPSS[c][0], "percentile": EPSS[c][1]}
                         for c in pedidos if c in EPSS]}

    monkeypatch.setattr(sg, "_baixar_json", _baixar)
    monkeypatch.setattr(sg, "_agora", lambda: AGORA)
    return chamadas


def dep(cve, sev="MEDIUM", pacote="pkg", **kw):
    return F("osv-scanner", sev, f"{pacote} 1.0: GHSA-x", "requirements.txt", 1, "GHSA-x",
             package=pacote, aliases=["GHSA-x", cve], **kw)


def test_kev_vira_critical_e_guarda_a_gravidade_original(internet):
    f = dep("CVE-2021-44228", "HIGH")
    avisos = []
    assert sg.aplicar_exploracao([f], 0.1, avisos) == (1, 1)
    assert (f.kev, f.severity, f.original_severity) == (True, "CRITICAL", "HIGH")
    assert f.epss == pytest.approx(0.94358) and f.epss_percentile == pytest.approx(0.99962)
    assert avisos == []


def test_epss_alto_sobe_para_high_e_baixo_nao_muda(internet):
    alto, baixo = dep("CVE-2024-1111", "LOW", "a"), dep("CVE-2024-2222", "MEDIUM", "b")
    assert sg.aplicar_exploracao([alto, baixo], 0.1, []) == (0, 1)
    assert (alto.severity, alto.original_severity) == ("HIGH", "LOW")
    assert (baixo.severity, baixo.original_severity) == ("MEDIUM", "")
    assert baixo.epss == pytest.approx(0.002)


def test_nunca_rebaixa(internet):
    f = dep("CVE-2024-2222", "CRITICAL")
    sg.aplicar_exploracao([f], 0.0001, [])
    assert (f.severity, f.original_severity) == ("CRITICAL", "")


def test_limiar_configuravel(internet):
    f = dep("CVE-2024-1111", "MEDIUM")
    assert sg.aplicar_exploracao([f], 0.5, []) == (0, 0)
    assert f.severity == "MEDIUM"


def test_sem_cve_nao_consulta_nada(internet):
    codigo = F("bandit", "HIGH", "m", "a.py", 1, "B602")
    sem_cve = F("osv-scanner", "HIGH", "m", rule="GHSA-y", package="p", aliases=["GHSA-y"])
    assert sg.aplicar_exploracao([codigo, sem_cve], 0.1, []) == (0, 0)
    assert internet == []


def test_alias_estranho_nao_vai_para_a_url(internet):
    f = dep("CVE-2024-1111")
    f.aliases.append("CVE-2024-1111&x=1")
    sg.aplicar_exploracao([f], 0.1, [])
    assert [u for u in internet if "&" in u] == []


def test_cache_de_um_dia(internet, monkeypatch):
    sg.aplicar_exploracao([dep("CVE-2021-44228")], 0.1, [])
    assert len(internet) == 2  # KEV + EPSS
    sg.aplicar_exploracao([dep("CVE-2021-44228")], 0.1, [])
    assert len(internet) == 2  # veio do cache

    monkeypatch.setattr(sg, "_agora", lambda: AGORA + timedelta(hours=25))
    sg.aplicar_exploracao([dep("CVE-2021-44228")], 0.1, [])
    assert len(internet) == 4  # venceu: baixa de novo


def test_sem_internet_usa_copia_antiga_e_avisa(internet, monkeypatch):
    sg.aplicar_exploracao([dep("CVE-2021-44228")], 0.1, [])

    def _caiu(url):
        raise OSError("sem rede")

    monkeypatch.setattr(sg, "_baixar_json", _caiu)
    monkeypatch.setattr(sg, "_agora", lambda: AGORA + timedelta(days=3))
    f, avisos = dep("CVE-2021-44228", "MEDIUM"), []
    sg.aplicar_exploracao([f], 0.1, avisos)
    assert f.kev and f.severity == "CRITICAL"
    assert f.epss == pytest.approx(0.94358)
    assert any("cópia de 2027-01-10" in a for a in avisos)
    assert any(a.startswith("EPSS indisponível") for a in avisos)


def test_sem_internet_e_sem_cache_so_avisa(monkeypatch):
    monkeypatch.setattr(sg, "_agora", lambda: AGORA)
    f, avisos = dep("CVE-2021-44228", "MEDIUM"), []
    assert sg.aplicar_exploracao([f], 0.1, avisos) == (0, 0)
    assert (f.kev, f.epss, f.severity) == (False, None, "MEDIUM")
    assert len(avisos) == 2


def test_cache_corrompido_e_ignorado(internet, tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_GATE_CACHE", str(tmp_path))
    (tmp_path / "exploracao.json").write_text("{quebrado", encoding="utf-8")
    f = dep("CVE-2021-44228")
    sg.aplicar_exploracao([f], 0.1, [])
    assert f.kev
    assert "CVE-2021-44228" in json.loads((tmp_path / "exploracao.json").read_text())["kev"]["cves"]


def test_agrupado_herda_kev_e_epss():
    principal = F("pip-audit", "HIGH", "m", package="p", rule="PYSEC-1")
    outro = F("osv-scanner", "CRITICAL", "m", package="p", rule="GHSA-1", kev=True,
              epss=0.9, epss_percentile=0.99, epss_high=True, original_severity="HIGH")
    junto = sg._merge([principal, outro])
    assert junto.kev and junto.epss_high and junto.epss == 0.9
    assert junto.original_severity == "HIGH"


def test_epss_baixo_aparece_sem_alerta(internet, tmp_path):
    sg.SCANNERS["falso"] = (None, lambda ctx: [dep("CVE-2024-2222", "HIGH")])
    r = sg.run_gate(sg.ScanContext(root=str(tmp_path), exploit_intel=True), ["CRITICAL"], ["falso"])
    f = r.findings[0]
    assert f.epss is not None and not f.exploited()
    md = sg.to_markdown(r)
    assert "_(EPSS 0.2%)_" in md and "⚠" not in md
    assert "⚠" not in sg.to_ai_prompt(r)
    assert "EPSS 0.2%" in sg.to_html(r)


def test_run_gate_e_relatorios(internet, tmp_path):
    sg.SCANNERS["falso"] = (None, lambda ctx: [dep("CVE-2021-44228", "MEDIUM", "log4j")])
    ctx = sg.ScanContext(root=str(tmp_path), exploit_intel=True)
    r = sg.run_gate(ctx, ["CRITICAL", "HIGH"], ["falso"])
    assert not r.passed
    assert r.exploracao == {"consultado": True, "kev": 1, "epss_alto": 1,
                            "epss_limiar": 0.1, "avisos": []}
    f = r.findings[0]
    assert sg.exploracao_texto(f) == ("explorada ativamente (CISA KEV) · EPSS 94.4% de chance "
                                      "de exploração em 30 dias · era MEDIUM")

    assert "**⚠ explorada ativamente (CISA KEV)" in sg.to_markdown(r)
    assert "explorada ativamente (CISA KEV)" in sg.to_ai_prompt(r)
    html = sg.to_html(r)
    assert "explorada (CISA KEV)" in html and "EPSS 94.4%" in html
    dados = sg.to_dict(r)
    assert dados["exploracao_real"]["kev"] == 1
    assert dados["achados"][0]["kev"] is True and dados["achados"][0]["original_severity"] == "MEDIUM"
    props = sg.to_sarif(r)["runs"][0]["results"][0]["properties"]
    assert props["cisaKev"] is True and props["originalSeverity"] == "MEDIUM"
    resumo = sg._resumo_dep_texto(sg.dependency_summary(r.findings)[0])
    assert "explorada ativamente (CISA KEV)" in resumo


def test_desligado_nao_consulta(internet, tmp_path):
    sg.SCANNERS["falso"] = (None, lambda ctx: [dep("CVE-2021-44228", "MEDIUM")])
    r = sg.run_gate(sg.ScanContext(root=str(tmp_path)), ["CRITICAL", "HIGH"], ["falso"])
    assert r.passed and internet == []
    assert sg.to_dict(r)["exploracao_real"] == {"consultado": False}


def test_baseline_continua_valendo(internet, tmp_path):
    """A mensagem não muda: o fingerprint do baseline continua o mesmo."""
    sg.SCANNERS["falso"] = (None, lambda ctx: [dep("CVE-2021-44228", "MEDIUM")])
    ctx = sg.ScanContext(root=str(tmp_path), exploit_intel=True)
    base = sg.run_gate(ctx, ["CRITICAL"], ["falso"], group=False)
    cache = sg.LineCache(str(tmp_path))
    from collections import Counter
    baseline = Counter(sg.fingerprint(f, cache) for f in base.findings)
    r = sg.run_gate(ctx, ["CRITICAL"], ["falso"], baseline=baseline)
    assert r.passed and r.baseline_count == 1


def test_ingles(internet, tmp_path):
    sg.set_lang("en")
    try:
        f = dep("CVE-2021-44228", "HIGH")
        sg.aplicar_exploracao([f], 0.1, [])
        assert sg.exploracao_texto(f).startswith("actively exploited (CISA KEV)")
    finally:
        sg.set_lang("pt")


@pytest.mark.parametrize("valor", ["2", "-0.1", "abc"])
def test_cli_limiar_invalido(cli, tmp_path, valor):
    cp = cli(str(tmp_path), "--epss-threshold", valor, "--only", "custom", "--no-config")
    assert cp.returncode == 2


def test_cli_ajuda_mostra_as_opcoes(cli):
    saida = cli("--help").stdout
    assert "--no-exploit-intel" in saida and "--epss-threshold" in saida
