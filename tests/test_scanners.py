"""Leitura da saída de cada ferramenta externa (simulada) e execução em paralelo."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

import security_gate as sg


def _fake_run(stdout="", efeito=None):
    """Substitui sg._run: devolve a saída que a ferramenta real devolveria."""

    def _run(cmd, timeout=None):
        if efeito:
            efeito(cmd)
        return subprocess.CompletedProcess(cmd, 1, stdout=stdout, stderr="")

    return _run


@pytest.fixture
def instalado(monkeypatch):
    monkeypatch.setattr(sg, "tool_available", lambda nome: True)


def test_bandit(monkeypatch, instalado, tmp_path):
    saida = {"results": [{"issue_severity": "HIGH", "issue_text": "senha fixa",
                          "filename": "app.py", "line_number": 3, "test_id": "B105"}]}
    monkeypatch.setattr(sg, "_run", _fake_run(json.dumps(saida)))
    (achado,) = sg.run_bandit(sg.ScanContext(root=str(tmp_path)))
    assert (achado.severity, achado.rule, achado.line) == ("HIGH", "B105", 3)


def test_bandit_no_modo_changed_recebe_so_os_py(monkeypatch, tmp_path):
    chamadas = []
    monkeypatch.setattr(sg, "_run", _fake_run("{}", efeito=chamadas.append))
    sg.run_bandit(sg.ScanContext(root=str(tmp_path), changed=["a.py", "b.js", "c/d.py"]))
    cmd = chamadas[0]
    assert "-r" not in cmd and cmd[-2:] == [str(tmp_path / "a.py"), str(tmp_path / "c/d.py")]
    with pytest.raises(sg.ScannerSkip):
        sg.run_bandit(sg.ScanContext(root=str(tmp_path), changed=["b.js"]))


def test_bandit_saida_quebrada_vira_erro_e_nao_zero_achados(monkeypatch, tmp_path):
    """Antes virava '0 achados' (falso PASSOU); agora o scanner aparece como 'com erro'."""
    monkeypatch.setattr(sg, "_run", _fake_run("isto não é json"))
    with pytest.raises(sg.ScannerError):
        sg.run_bandit(sg.ScanContext(root=str(tmp_path)))


def test_pip_audit(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12\n", encoding="utf-8")
    saida = {"dependencies": [{"name": "flask", "version": "0.12", "vulns": [
        {"id": "PYSEC-2019-179", "fix_versions": ["1.0"]}]}]}
    monkeypatch.setattr(sg, "_run", _fake_run(json.dumps(saida)))
    (achado,) = sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert achado.rule == "PYSEC-2019-179" and "1.0" in achado.fix
    assert achado.file == "requirements.txt"


def test_gitleaks(monkeypatch, tmp_path):
    vazamentos = [{"RuleID": "generic-api-key", "File": "app.py", "StartLine": 2},
                  {"RuleID": "generic-api-key", "File": "venv/x.py", "StartLine": 1}]

    def grava_relatorio(cmd):
        Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(vazamentos), encoding="utf-8")

    monkeypatch.setattr(sg, "_run", _fake_run(efeito=grava_relatorio))
    achados = sg.run_gitleaks(sg.ScanContext(root=str(tmp_path), excludes=["venv"]))
    assert [(f.file, f.severity) for f in achados] == [("app.py", "CRITICAL")]


def test_semgrep(monkeypatch, tmp_path):
    saida = {"results": [
        {"check_id": "python.flask.x", "path": "app.py", "start": {"line": 5},
         "extra": {"severity": "ERROR", "message": "  problema  "}},
        {"check_id": "js.y", "path": "a.js", "start": {"line": 1},
         "extra": {"severity": "WARNING", "message": "aviso"}}]}
    monkeypatch.setattr(sg, "_run", _fake_run(json.dumps(saida)))
    achados = sg.run_semgrep(sg.ScanContext(root=str(tmp_path)))
    assert [(f.severity, f.message) for f in achados] == [("HIGH", "problema"), ("MEDIUM", "aviso")]


def test_osv_tenta_sintaxe_antiga_se_a_nova_falhar(monkeypatch, tmp_path):
    respostas = iter(["Error: unknown command", json.dumps({"results": []})])
    chamadas = []

    def _run(cmd, timeout=None):
        chamadas.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=next(respostas), stderr="")

    monkeypatch.setattr(sg, "_run", _run)
    assert sg.run_osv(sg.ScanContext(root=str(tmp_path))) == []
    assert chamadas[0][1:3] == ["scan", "source"] and chamadas[1][1] == "--format"


@pytest.mark.parametrize(("cvss", "esperado"), [
    ("9.8", "CRITICAL"), ("7.0", "HIGH"), ("4.0", "MEDIUM"), ("0.1", "LOW"), ("", ""), (None, "")])
def test_cvss_para_gravidade(cvss, esperado):
    assert sg._cvss_to_sev(cvss) == esperado


def test_paralelo_timeout_skip_e_estrito(tmp_path):
    def lento(ctx):
        sg._run([sys.executable, "-c", "import time; time.sleep(10)"], ctx.timeout)
        return []

    def pula(ctx):
        raise sg.ScannerSkip("nada a fazer")

    def quebra(ctx):
        raise RuntimeError("bug no scanner")

    sg.SCANNERS.update({
        "_lento": (None, lento), "_pula": (None, pula), "_quebra": (None, quebra),
        "_ok": (None, lambda ctx: [sg.Finding("_ok", "LOW", "aviso")]),
    })
    ctx = sg.ScanContext(root=str(tmp_path), timeout=1)
    r = sg.run_gate(ctx, sg.DEFAULT_FAIL_ON, ["_lento", "_pula", "_quebra", "_ok"])
    assert r.ran == ["_ok"] and r.passed
    assert any("tempo esgotado" in x for x in r.failed) and any("bug no scanner" in x for x in r.failed)
    assert r.skipped == ["_pula (nada a fazer)"]
    assert r.total_seconds < 8

    estrito = sg.run_gate(ctx, sg.DEFAULT_FAIL_ON, ["_quebra", "_ok"], strict=True)
    assert not estrito.passed and estrito.strict_failed


def test_scanner_nao_instalado_e_pulado(monkeypatch, tmp_path):
    monkeypatch.setattr(sg, "tool_available", lambda nome: False)
    r = sg.run_gate(sg.ScanContext(root=str(tmp_path)), sg.DEFAULT_FAIL_ON, ["bandit", "custom"])
    assert r.ran == ["custom"] and r.skipped == ["bandit (não instalado)"]


@pytest.mark.parametrize("codigo, sev", [
    ("9 digest = md5(self.email.lower().encode()).hexdigest()\n", "MEDIUM"),  # Gravatar
    ("9 hash_pass = hashlib.md5(password).hexdigest()\n", "HIGH"),            # senha
])
def test_bandit_md5_so_reprova_com_senha(monkeypatch, instalado, tmp_path, codigo, sev):
    saida = {"results": [{"issue_severity": "HIGH", "issue_text": "Use of weak MD5 hash",
                          "filename": "models.py", "line_number": 9, "test_id": "B324",
                          "code": codigo}]}
    monkeypatch.setattr(sg, "_run", _fake_run(json.dumps(saida)))
    (achado,) = sg.run_bandit(sg.ScanContext(root=str(tmp_path)))
    assert achado.severity == sev


def test_bandit_e_semgrep_em_arquivo_de_teste_viram_low(monkeypatch, tmp_path):
    achados = [sg.Finding("bandit", "HIGH", "debug=True", "tests/test_app.py", 3, "B201"),
               sg.Finding("semgrep", "HIGH", "x", "app/views.py", 4, "python.x.y"),
               sg.Finding("semgrep", "HIGH", "segredo", "tests/conf.py", 5,
                          "generic.secrets.security.detected-private-key")]
    monkeypatch.setattr(sg, "SCANNERS", {"falso": (None, lambda ctx: list(achados))})
    r = sg.run_gate(sg.ScanContext(root=str(tmp_path)), ["HIGH"], None, group=False)
    sev = {f.file: f.severity for f in r.findings}
    assert sev == {"tests/test_app.py": "LOW", "app/views.py": "HIGH", "tests/conf.py": "HIGH"}
