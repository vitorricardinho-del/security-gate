"""Regras de fluxo de dado (taint) que o gate passa para o semgrep.

Os testes de formato rodam sempre. O teste que roda o semgrep de verdade nos
exemplos de tests/fixtures/taint só roda se o semgrep estiver instalado
(no GitHub Actions ele é instalado no job Linux).
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import security_gate as sg

FIXTURES = Path(__file__).parent / "fixtures" / "taint"


def test_regras_bem_formadas():
    regras = json.loads(sg.semgrep_taint_yaml())["rules"]
    ids = [r["id"] for r in regras]
    assert len(ids) == len(set(ids)) == len(sg.TAINT_RULE_IDS)
    for r in regras:
        assert r["id"].startswith("sg-taint-")
        assert r["mode"] == "taint"
        assert r["pattern-sources"] and r["pattern-sinks"]
        assert r["metadata"]["fix"] and r["metadata"]["cwe"].startswith("CWE-")


def test_categoria_de_cada_regra_junta_com_os_outros_scanners():
    """A mensagem cai na mesma categoria do bandit/semgrep auto (vira um item só)."""
    esperado = {
        "sqli": "sql-injection", "cmdi": "shell-injection", "ssti": "ssti",
        "path": "path-traversal", "ssrf": "ssrf", "redirect": "open-redirect",
        "eval": "code-eval", "deserial": "deserialization", "xss": "xss",
        "nosqli": "nosql-injection",
    }
    for r in sg.TAINT_RULES:
        tipo = r["id"].rsplit("-", 1)[-1]
        if tipo in esperado:
            f = sg.Finding("semgrep", "HIGH", r["message"], "a.py", 1, r["id"])
            assert sg.issue_category(f) == esperado[tipo], r["id"]


def test_semgrep_recebe_as_regras_e_apaga_o_arquivo(monkeypatch, tmp_path):
    vistos = {}

    def _run(cmd, timeout=None):
        arq = Path(cmd[cmd.index("--config", cmd.index("auto")) + 1])
        vistos["arquivo"] = arq
        vistos["conteudo"] = arq.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout='{"results": []}', stderr="")

    monkeypatch.setattr(sg, "_run", _run)
    sg.run_semgrep(sg.ScanContext(root=str(tmp_path)))
    assert "sg-taint-py-sqli" in vistos["conteudo"]
    assert not vistos["arquivo"].exists()


def test_no_taint_nao_passa_as_regras(monkeypatch, tmp_path):
    chamadas = []

    def _run(cmd, timeout=None):
        chamadas.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"results": []}', stderr="")

    monkeypatch.setattr(sg, "_run", _run)
    sg.run_semgrep(sg.ScanContext(root=str(tmp_path), semgrep_taint=False))
    assert chamadas[0].count("--config") == 1


def test_resultado_tem_id_curto_e_dica():
    (f,) = sg.parse_semgrep_json({"results": [{
        "check_id": "C.Users.x.AppData.Local.Temp.sg_taint_q1.sg-taint-js-cmdi",
        "path": "server.js", "start": {"line": 12},
        "extra": {"severity": "ERROR", "message": "Injeção de comando",
                  "metadata": {"fix": "Use execFile", "source": "security-gate"}}}]})
    assert (f.rule, f.severity, f.fix) == ("sg-taint-js-cmdi", "HIGH", "Use execFile")


def test_regra_do_registro_semgrep_continua_com_id_completo():
    (f,) = sg.parse_semgrep_json({"results": [{
        "check_id": "python.flask.security.audit.debug-enabled.debug-enabled",
        "path": "app.py", "start": {"line": 3},
        "extra": {"severity": "WARNING", "message": "debug", "metadata": {"fix": "x"}}}]})
    assert f.rule == "python.flask.security.audit.debug-enabled.debug-enabled" and f.fix == ""


def test_exportar_regras(cli, tmp_path):
    destino = tmp_path / "regras.yaml"
    r = cli("--export-semgrep-rules", destino)
    assert r.returncode == 0
    assert json.loads(destino.read_text(encoding="utf-8"))["rules"]


def test_list_rules_mostra_as_de_fluxo(cli):
    assert "sg-taint-py-sqli" in cli("--list-rules").stdout


# --------------------------------------------------------------------------- #
# Semgrep de verdade nos exemplos anotados (ruleid: / ok:)
# --------------------------------------------------------------------------- #
def _semgrep_funciona() -> bool:
    if not shutil.which("semgrep"):
        return False
    try:
        return subprocess.run(["semgrep", "--version"], capture_output=True,
                              timeout=120, check=False).returncode == 0
    except OSError:
        return False


@pytest.mark.skipif(not _semgrep_funciona(), reason="semgrep não instalado")
def test_regras_nos_exemplos(tmp_path):
    # o semgrep pula pastas "tests/" por padrão: copia os exemplos para fora
    projeto = tmp_path / "proj"
    shutil.copytree(FIXTURES, projeto)
    regras = tmp_path / "taint.yaml"
    regras.write_text(sg.semgrep_taint_yaml(), encoding="utf-8")
    cp = subprocess.run(["semgrep", "scan", "--config", str(regras), "--json", "--metrics=off",
                         "-q", str(projeto)], capture_output=True, text=True, encoding="utf-8",
                        timeout=600, check=False)
    dados = json.loads(cp.stdout)
    assert not dados.get("errors"), dados["errors"]
    achados = {(Path(f.file).name, f.line, f.rule) for f in sg.parse_semgrep_json(dados)}

    esperado, proibido = set(), set()
    for arq in FIXTURES.iterdir():
        for n, linha in enumerate(arq.read_text(encoding="utf-8").splitlines(), 1):
            m = re.search(r"\b(ruleid|ok): (sg-taint-[\w-]+)", linha)
            if m:
                alvo = esperado if m.group(1) == "ruleid" else proibido
                alvo.add((arq.name, n + 1, m.group(2)))

    assert {r for _, _, r in esperado} == sg.TAINT_RULE_IDS, "toda regra precisa de exemplo"
    assert esperado - achados == set(), "deveria ter apontado"
    assert achados & proibido == set(), "falso alarme em código seguro"
    assert achados - esperado == set(), "apontou algo sem anotação"
