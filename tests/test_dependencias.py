"""Vulnerabilidade de dependência apontada por pip-audit E osv-scanner vira um item só."""

import json
import subprocess

import security_gate as sg


def _pip_audit(vulns, monkeypatch, tmp_path, pacote="flask", versao="0.12"):
    (tmp_path / "requirements.txt").write_text(f"{pacote}=={versao}\n", encoding="utf-8")
    saida = {"dependencies": [{"name": pacote, "version": versao, "vulns": vulns}]}
    monkeypatch.setattr(sg, "_run", lambda cmd, timeout=None: subprocess.CompletedProcess(
        cmd, 1, stdout=json.dumps(saida), stderr=""))
    return sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))


def _osv(pacote, ids, aliases_vuln=(), max_severity="7.5"):
    return sg.parse_osv_json({"results": [{
        "source": {"path": "requirements.txt"},
        "packages": [{
            "package": {"name": pacote, "version": "0.12", "ecosystem": "PyPI"},
            "vulnerabilities": [{"id": ids[0], "aliases": list(aliases_vuln),
                                 "summary": "resumo da falha"}],
            "groups": [{"ids": list(ids), "max_severity": max_severity}],
        }],
    }]}, [])


def test_pip_audit_guarda_pacote_e_apelidos(monkeypatch, tmp_path):
    (achado,) = _pip_audit([{"id": "PYSEC-2019-179", "fix_versions": ["1.0"],
                             "aliases": ["CVE-2019-1010083", "GHSA-5wv5-4vpf-pj6m"]}],
                           monkeypatch, tmp_path)
    assert achado.package == "flask"
    assert achado.aliases == ["PYSEC-2019-179", "CVE-2019-1010083", "GHSA-5wv5-4vpf-pj6m"]


def test_pip_audit_sem_aliases_continua_funcionando(monkeypatch, tmp_path):
    (achado,) = _pip_audit([{"id": "PYSEC-1", "fix_versions": []}], monkeypatch, tmp_path)
    assert achado.aliases == ["PYSEC-1"]


def test_osv_guarda_ids_do_grupo_e_apelidos():
    (achado,) = _osv("flask", ["GHSA-5wv5-4vpf-pj6m", "PYSEC-2019-179"], ["CVE-2019-1010083"])
    assert achado.package == "flask"
    assert set(achado.aliases) == {"GHSA-5wv5-4vpf-pj6m", "PYSEC-2019-179", "CVE-2019-1010083"}


def _dep(tool, pacote, *ids, sev="HIGH", fix=""):
    return sg.Finding(tool, sev, f"{pacote}: {ids[0]}", "requirements.txt", 0, ids[0], fix,
                      package=pacote, aliases=list(ids))


def test_mesma_vuln_nos_dois_scanners_vira_um_item():
    pa = _dep("pip-audit", "flask", "PYSEC-2019-179", "CVE-2019-1010083", fix="Atualize flask para 1.0.")
    osv = _dep("osv-scanner", "Flask", "GHSA-5wv5-4vpf-pj6m", "cve-2019-1010083")  # caixa diferente
    (item,) = sg.group_findings([pa, osv])
    assert item is pa and [o.tool for o in item.also] == ["osv-scanner"]


def test_gravidade_maior_vence_e_herda_a_dica():
    pa = _dep("pip-audit", "jinja2", "PYSEC-1", "CVE-1", sev="HIGH", fix="Atualize jinja2 para 3.1.")
    osv = _dep("osv-scanner", "Jinja2", "GHSA-1", "CVE-1", sev="CRITICAL")
    (item,) = sg.group_findings([pa, osv])
    assert item is osv and item.severity == "CRITICAL" and item.fix == pa.fix


def test_nao_junta_pacotes_ou_vulns_diferentes():
    achados = [
        _dep("pip-audit", "flask", "PYSEC-1", "CVE-1"),
        _dep("osv-scanner", "jinja2", "GHSA-9", "CVE-1"),     # mesmo CVE, outro pacote
        _dep("osv-scanner", "flask", "GHSA-2", "CVE-2"),      # mesmo pacote, outra vuln
    ]
    assert len(sg.group_findings(achados)) == 3


def test_um_grupo_do_osv_liga_dois_achados_do_pip_audit():
    """O osv junta PYSEC-1 e PYSEC-2 num grupo; o pip-audit lista separado."""
    a = _dep("pip-audit", "requests", "PYSEC-1")
    b = _dep("pip-audit", "requests", "PYSEC-2")
    osv = _dep("osv-scanner", "requests", "GHSA-x", "PYSEC-1", "PYSEC-2")
    (item,) = sg.group_findings([a, b, osv])
    assert len(sg.flatten_findings([item])) == 3


def test_nomes_de_pacote_normalizados():
    pa = _dep("pip-audit", "typing_extensions", "PYSEC-7")
    osv = _dep("osv-scanner", "Typing.Extensions", "PYSEC-7")
    assert len(sg.group_findings([pa, osv])) == 1


def test_json_inclui_pacote_e_apelidos():
    r = sg.GateResult(findings=sg.group_findings([
        _dep("pip-audit", "flask", "PYSEC-1", "CVE-1"), _dep("osv-scanner", "flask", "GHSA-1", "CVE-1")]))
    dados = json.loads(json.dumps(sg.to_dict(r)))
    (item,) = dados["achados"]
    assert item["package"] == "flask" and item["also"][0]["tool"] == "osv-scanner"
