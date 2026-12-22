"""Scanner que quebra não pode virar '0 achados'; dependências com linha, versão e resumo."""

import json
import subprocess

import pytest

import security_gate as sg


def _cp(stdout="", stderr="", code=1):
    return subprocess.CompletedProcess(["x"], code, stdout=stdout, stderr=stderr)


# --- saída dos scanners -------------------------------------------------------- #
def test_saida_vazia_com_codigo_0_e_nada_achado():
    assert sg._json_do_scanner(_cp("", code=0)) == {}


@pytest.mark.parametrize("cp", [_cp("", "ERROR: algo quebrou", 2), _cp("<html>", "", 1)])
def test_saida_vazia_ou_quebrada_com_erro(cp):
    with pytest.raises(sg.ScannerError):
        sg._json_do_scanner(cp)


def test_erro_curto_pega_a_linha_util():
    err = ("WARNING:pip_audit._cli:aviso qualquer\n"
           "ERROR:pip_audit._virtual_env:internal pip failure: ERROR: Cannot install x and y "
           "because these package versions have conflicting dependencies.\n")
    msg = sg._erro_curto(_cp("", err, 1))
    assert msg.startswith("saiu com código 1: Cannot install x and y")


def test_pip_audit_com_conflito_explica(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("supabase==2.3.0\n", encoding="utf-8")
    err = "ERROR:pip_audit._virtual_env:internal pip failure: ERROR: Cannot install " \
          f"-r {tmp_path / 'requirements.txt'} (line 1) because these package versions " \
          "have conflicting dependencies.\n"
    monkeypatch.setattr(sg, "_run", lambda cmd, timeout=None: _cp("", err, 1))
    with pytest.raises(sg.ScannerError) as e:
        sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert "não instalam juntas" in str(e.value)
    assert str(tmp_path) not in str(e.value)


def test_osv_sem_dependencias_e_pulado(monkeypatch, tmp_path):
    monkeypatch.setattr(sg, "_run", lambda cmd, timeout=None: _cp(
        "", "No package sources found, --help for usage information.", 128))
    with pytest.raises(sg.ScannerSkip):
        sg.run_osv(sg.ScanContext(root=str(tmp_path)))


def test_osv_quebrado_vira_erro(monkeypatch, tmp_path):
    monkeypatch.setattr(sg, "_run", lambda cmd, timeout=None: _cp("panic", "fatal error", 2))
    with pytest.raises(sg.ScannerError):
        sg.run_osv(sg.ScanContext(root=str(tmp_path)))


def test_gitleaks_usa_redact_e_erro_vira_falha(monkeypatch, tmp_path):
    cmds = []
    monkeypatch.setattr(sg, "_run", lambda cmd, timeout=None: cmds.append(cmd) or _cp("", "x", 126))
    with pytest.raises(sg.ScannerError):
        sg.run_gitleaks(sg.ScanContext(root=str(tmp_path)))
    assert "--redact" in cmds[0]


def _gate_com(scanners, strict=False):
    sg.SCANNERS.clear()
    sg.SCANNERS.update(scanners)
    return sg.run_gate(sg.ScanContext(root="."), ["HIGH"], list(scanners), strict=strict)


def _quebra(ctx):
    raise sg.ScannerError("saiu com código 1: boom")


def test_gate_mostra_scanner_com_erro_e_fica_incompleto(capsys):
    r = _gate_com({"ok": (None, lambda ctx: []), "ruim": (None, _quebra)})
    assert r.passed and r.failed == ["ruim (saiu com código 1: boom)"]
    sg.print_report(r, ["HIGH"])
    saida = capsys.readouterr().out
    assert "INCOMPLETO" in saida and "PASSOU" not in saida


def test_strict_reprova_quando_scanner_quebra():
    r = _gate_com({"ruim": (None, _quebra)}, strict=True)
    assert not r.passed


# --- dependências: linha, indireta, versão corrigida ------------------------- #
def _osv_data(origem, nome, versao, fixed=("10.3.0",), ids=("GHSA-1",)):
    return {"results": [{"source": {"path": str(origem)}, "packages": [{
        "package": {"name": nome, "version": versao, "ecosystem": "PyPI"},
        "vulnerabilities": [{"id": i, "summary": "falha", "affected": [{
            "package": {"name": nome}, "ranges": [{"events": [
                {"introduced": "0"}, *({"fixed": f} for f in fixed)]}]}]} for i in ids],
        "groups": [{"ids": list(ids), "max_severity": "9.8"}],
    }]}]}


def test_osv_linha_versao_e_direta(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("# deps\nFlask==3.0.0\nPillow==10.2.0  # imagens\n", encoding="utf-8")
    (f,) = sg.parse_osv_json(_osv_data(req, "pillow", "10.2.0", fixed=("9.0.0", "10.3.0")), [])
    assert f.line == 3 and not f.indirect and f.fix_version == "10.3.0"
    assert "10.3.0 ou mais nova" in f.fix


def test_osv_dependencia_indireta(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.19.0\n", encoding="utf-8")
    (f,) = sg.parse_osv_json(_osv_data(req, "urllib3", "1.23.0", fixed=("1.24.2",)), [])
    assert f.indirect and f.line == 0 and "(indireta)" in f.message
    assert "urllib3>=1.24.2" in f.fix


def test_nome_parecido_nao_confunde(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("flask-cors>=4.0.0\nflask==3.0.0\n", encoding="utf-8")
    assert sg._dep_line(str(req), "flask", {}) == (2, False)
    assert sg._dep_line(str(req), "flask_cors", {}) == (1, False)


def test_package_json(tmp_path):
    pj = tmp_path / "package.json"
    pj.write_text('{\n  "dependencies": {\n    "lodash": "4.17.0"\n  }\n}\n', encoding="utf-8")
    assert sg._dep_line(str(pj), "lodash", {}) == (3, False)
    assert sg._dep_line(str(pj), "minimist", {}) == (0, True)


@pytest.mark.parametrize("a, b", [("10.3.0", "10.2.9"), ("2.0", "2.0rc1"), ("1.10", "1.9")])
def test_comparacao_de_versoes(a, b):
    assert sg._ver_key(a) > sg._ver_key(b)


def test_pip_audit_linha_e_versao(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("x\nflask==0.12\n", encoding="utf-8")
    saida = {"dependencies": [{"name": "flask", "version": "0.12", "vulns": [
        {"id": "PYSEC-1", "fix_versions": ["2.2.5", "1.0"]}]}]}
    monkeypatch.setattr(sg, "_run", lambda cmd, timeout=None: _cp(json.dumps(saida)))
    (f,) = sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert f.line == 2 and f.fix_version == "1.0"


def test_resumo_por_pacote():
    def dep(tool, pkg, ver, sev, fixv, *ids):
        return sg.Finding(tool, sev, f"{pkg} {ver}: {ids[0]}", "requirements.txt", 1, ids[0],
                          package=pkg, aliases=list(ids), fix_version=fixv)
    achados = sg.group_findings([
        dep("osv-scanner", "pillow", "10.2.0", "CRITICAL", "10.3.0", "G1", "CVE-1"),
        dep("pip-audit", "Pillow", "10.2.0", "HIGH", "10.3.0", "P1", "CVE-1"),
        dep("osv-scanner", "pillow", "10.2.0", "MEDIUM", "12.0.0", "G2"),
        dep("osv-scanner", "flask", "3.0.0", "MEDIUM", "3.1.3", "G3"),
    ])
    (pil, fl) = sg.dependency_summary(achados)
    assert (pil["pacote"], pil["falhas"], pil["pior"], pil["atualizar_para"]) == \
        ("pillow", 2, "CRITICAL", "12.0.0")
    assert fl["atualizar_para"] == "3.1.3"
    texto = sg.to_markdown(sg.GateResult(findings=achados))
    assert "pillow 10.2.0: 2 falha(s), pior CRITICAL → atualize para 12.0.0" in texto


def test_baseline_de_dependencia_nao_muda_com_a_linha(tmp_path):
    """Baseline criado antes (sem linha) continua reconhecendo o mesmo achado."""
    (tmp_path / "requirements.txt").write_text("pillow==10.2.0\n", encoding="utf-8")
    cache = sg.LineCache(str(tmp_path))
    antes = sg.Finding("osv-scanner", "HIGH", "pillow 10.2.0: G1", "requirements.txt", 0, "G1",
                       package="pillow")
    depois = sg.Finding("osv-scanner", "HIGH", "pillow 10.2.0: G1", "requirements.txt", 1, "G1",
                        package="pillow")
    assert sg.fingerprint(antes, cache) == sg.fingerprint(depois, cache)
