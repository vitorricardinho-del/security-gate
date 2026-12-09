"""
v5.14: três fontes de alarme falso vistas em apps limpos (flask, microblog,
node-express-realworld). Cada fix tem o caso que deixou de ser acusado e o
caso de verdade que continua sendo acusado.
"""

import dataclasses
import json
import subprocess

import pytest
from conftest import regras, rodar_custom
from test_flask_projeto import APP

import security_gate as sg


def _sg033(achados) -> list[int]:
    return sorted(f.line for f in achados if f.rule == "SG033")


# --- Fix 1: SG033 com string constante ------------------------------------- #
@pytest.mark.parametrize("js", [
    # microblog app/templates/base.html: aspas do Jinja dentro da string JS
    """el.innerHTML = '<img src="{{ url_for('static', filename='loading.gif') }}">';""",
    """el.outerHTML = "<a href='{{ url_for("index") }}'>voltar</a>";""",
    # valor fixo na linha de baixo
    "el.innerHTML =\n    '<p>carregando...</p>';",
    "el.insertAdjacentHTML('beforeend',\n    '<li>novo</li>');",
])
def test_sg033_string_constante_nao_e_xss(projeto, js):
    raiz = projeto({"templates/base.html": f"<script>\n{js}\n</script>\n"})
    assert _sg033(rodar_custom(raiz)) == []


@pytest.mark.parametrize("js", [
    "el.innerHTML = dado;",
    "el.innerHTML =\n    dado;",                                   # variável na linha de baixo
    "el.innerHTML = `<b>${nome}</b>`;",
    "el.innerHTML = '<b>' + nome + '</b>';",
    "el.innerHTML = monta(x);",
    "el.innerHTML = '<b>{{ a }}</b>' + nome;",                     # Jinja não esconde o +
    "el.insertAdjacentHTML('beforeend',\n    item);",
])
def test_sg033_dado_dinamico_continua_acusado(projeto, js):
    raiz = projeto({"templates/base.html": f"<script>\n{js}\n</script>\n"})
    assert _sg033(rodar_custom(raiz)) == [2]


def test_sg033_react_continua_acusado(projeto):
    raiz = projeto({"c.jsx": "const A = () => <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
                             "const B = () => <div dangerouslySetInnerHTML={{ __html: '<br/>' }} />;\n"})
    assert _sg033(rodar_custom(raiz)) == [1]


def test_sg033_linha_de_baixo_comentada_nao_vale_como_texto_fixo(projeto):
    raiz = projeto({"app.js": "el.innerHTML =\n// '<p>x</p>'\n  dado;\n"})
    assert _sg033(rodar_custom(raiz)) == [1]


# --- Fix 2: examples/, demo/, tutorial/ ------------------------------------ #
@pytest.mark.parametrize("rel, esperado", [
    ("examples/tutorial/flaskr/auth.py", True),
    ("docs/Samples/app.py", True),
    ("demo/app.js", True),
    ("src/example.py", False),          # nome do arquivo não conta, só a pasta
    ("src/app.py", False),
])
def test_eh_codigo_de_exemplo(rel, esperado):
    assert sg._eh_codigo_de_exemplo(rel) is esperado


def test_flask_em_examples_so_avisa(projeto):
    raiz = projeto({"examples/tutorial/app.py": APP})
    achados = {f.rule: f for f in rodar_custom(raiz)}
    assert {"SG028", "SG029"} <= set(achados)
    assert all(f.severity == "LOW" for f in achados.values())
    assert "código de exemplo: era MEDIUM" in achados["SG028"].message


def test_flask_fora_de_examples_continua_medium(projeto):
    achados = {f.rule: f for f in rodar_custom(projeto({"app.py": APP}))}
    assert achados["SG028"].severity == achados["SG029"].severity == "MEDIUM"


def test_examples_desligado_volta_a_valer(projeto):
    raiz = projeto({"examples/app.py": APP})
    achados = sg.run_custom(sg.ScanContext(root=str(raiz), examples_low=False))
    assert {f.rule: f.severity for f in achados}["SG028"] == "MEDIUM"


def test_segredo_em_examples_continua_grave(projeto):
    raiz = projeto({"examples/app.py": "k = 'AIzaSyA1234567890abcdefghijklmnopqrstuv'\n"})  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    (achado,) = [f for f in rodar_custom(raiz) if f.rule == "SG011"]
    assert achado.severity == "CRITICAL"


def test_bandit_e_semgrep_em_examples_viram_low(monkeypatch, tmp_path):
    achados = [sg.Finding("bandit", "HIGH", "x", "examples/app.py", 3, "B602"),
               sg.Finding("semgrep", "HIGH", "x", "app/views.py", 4, "python.x.y"),
               sg.Finding("semgrep", "HIGH", "segredo", "demo/conf.py", 5,
                          "generic.secrets.security.detected-private-key")]
    monkeypatch.setattr(sg, "SCANNERS", {"falso": (None, lambda ctx: [dataclasses.replace(f)
                                                                      for f in achados])})
    r = sg.run_gate(sg.ScanContext(root=str(tmp_path)), ["HIGH"], None, group=False)
    assert {f.file: f.severity for f in r.findings} == {
        "examples/app.py": "LOW", "app/views.py": "HIGH", "demo/conf.py": "HIGH"}
    desligado = sg.run_gate(sg.ScanContext(root=str(tmp_path), examples_low=False),
                            ["HIGH"], None, group=False)
    assert {f.file: f.severity for f in desligado.findings}["examples/app.py"] == "HIGH"


def test_toml_e_flag_desligam(projeto, cli):
    raiz = projeto({"examples/app.py": APP})
    padrao = cli(raiz, "--only", "custom", "--no-config", "--fail-on", "MEDIUM")
    assert padrao.returncode == 0, padrao.stdout
    flag = cli(raiz, "--only", "custom", "--no-config", "--fail-on", "MEDIUM", "--no-exclude-examples")
    assert flag.returncode == 1, flag.stdout
    (raiz / "security_gate.toml").write_text("[gate]\nexclude_examples = false\n", encoding="utf-8")
    toml = cli(raiz, "--only", "custom", "--fail-on", "MEDIUM")
    assert toml.returncode == 1, toml.stdout


def test_lang_en_traduz_a_marca(projeto, cli):
    r = cli(projeto({"examples/app.py": APP}), "--only", "custom", "--no-config", "--lang", "en")
    assert "[example code: was MEDIUM]" in r.stdout


# --- Fix 3: hash bcrypt em comentário (semgrep) ---------------------------- #
BCRYPT = "generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash"
HASH = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"


def _resultado(check_id, path, lines, line=3):
    return {"check_id": check_id, "path": path, "start": {"line": line},
            "extra": {"severity": "ERROR", "message": "achado", "lines": lines}}


@pytest.mark.parametrize("path, lines", [
    ("app/data/user-dao.js", f'    // password: "{HASH}"'),
    ("config/seed.js", f" * senha do admin: {HASH}"),
    ("seed.py", f"# admin -> {HASH}"),
])
def test_bcrypt_em_comentario_e_descartado(path, lines):
    assert sg.parse_semgrep_json({"results": [_resultado(BCRYPT, path, lines)]}) == []


def test_bcrypt_no_codigo_continua():
    dados = {"results": [_resultado(BCRYPT, "seed.js", f'const h = "{HASH}";')]}
    (achado,) = sg.parse_semgrep_json(dados)
    assert achado.severity == "HIGH"


def test_segredo_de_verdade_em_comentario_continua():
    dados = {"results": [
        _resultado("generic.secrets.security.detected-private-key", "a.js",
                   "// -----BEGIN RSA PRIVATE KEY-----"),
        _resultado("generic.secrets.security.detected-generic-api-key", "b.py", "# api_key = abc123"),
    ]}
    assert len(sg.parse_semgrep_json(dados)) == 2


def test_bcrypt_requires_login_le_a_linha_do_arquivo(tmp_path):
    arq = tmp_path / "user.js"
    arq.write_text(f'const a = 1;\n\n// hash: "{HASH}"\nconst h = "{HASH}";\n', encoding="utf-8")
    dados = {"results": [_resultado(BCRYPT, str(arq), "requires login", line=3),
                         _resultado(BCRYPT, str(arq), "requires login", line=4)]}
    assert [f.line for f in sg.parse_semgrep_json(dados)] == [4]


def test_bcrypt_pelo_run_semgrep(monkeypatch, tmp_path):
    saida = {"results": [_resultado(BCRYPT, "a.js", f"// {HASH}"),
                         _resultado("js.y", "a.js", "x = 1", line=1)]}

    def _run(cmd, timeout=None):
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(saida), stderr="")

    monkeypatch.setattr(sg, "_run", _run)
    assert regras(sg.run_semgrep(sg.ScanContext(root=str(tmp_path)))) == {"js.y"}


# --- pip-audit: audita o projeto, nunca o ambiente que roda o gate --------- #
def _pip_audit_fake(monkeypatch, chamadas):
    saida = {"dependencies": [{"name": "flask", "version": "0.12", "vulns": [
        {"id": "PYSEC-1", "fix_versions": ["1.0"]}]}]}

    def _run(cmd, timeout=None):
        chamadas.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(saida), stderr="")

    monkeypatch.setattr(sg, "_run", _run)


def test_pip_audit_sem_manifesto_pula_e_nao_audita_o_ambiente(monkeypatch, tmp_path):
    chamadas = []
    _pip_audit_fake(monkeypatch, chamadas)
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    with pytest.raises(sg.ScannerSkip):
        sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert chamadas == []


def test_pip_audit_pyproject_sem_project_pula(monkeypatch, tmp_path):
    chamadas = []
    _pip_audit_fake(monkeypatch, chamadas)
    (tmp_path / "pyproject.toml").write_text("[tool.ruff]\nline-length = 100\n", encoding="utf-8")
    with pytest.raises(sg.ScannerSkip):
        sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert chamadas == []


def test_pip_audit_usa_o_pyproject(monkeypatch, tmp_path):
    chamadas = []
    _pip_audit_fake(monkeypatch, chamadas)
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = [\n  "flask==0.12",\n]\n', encoding="utf-8")
    (achado,) = sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert chamadas == [["pip-audit", "-f", "json", str(tmp_path)]]
    assert (achado.file, achado.line, achado.severity) == ("pyproject.toml", 4, "HIGH")


def test_pip_audit_requirements_continua_igual(monkeypatch, tmp_path):
    chamadas = []
    _pip_audit_fake(monkeypatch, chamadas)
    (tmp_path / "requirements.txt").write_text("flask==0.12\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n', encoding="utf-8")
    (achado,) = sg.run_pip_audit(sg.ScanContext(root=str(tmp_path)))
    assert chamadas[0][:3] == ["pip-audit", "-r", str(tmp_path / "requirements.txt")]
    assert (achado.file, achado.line) == ("requirements.txt", 1)


# --- SG010: "|safe" no texto da página não é filtro do Jinja --------------- #
@pytest.mark.parametrize("html, acusa", [
    ("<div>{{ texto|safe }}</div>", True),
    ("<div>{{ post.body | markdown | safe }}</div>", True),
    ("{% set corpo = texto|safe %}", True),
    ('<div class="msg">Filtro |safe no template (desliga a proteção)</div>', False),  # relatório do gate
    ("<p>Só use |safe em conteúdo seu.</p>", False),
    ("<script>var d = {{ dados | tojson | safe }};</script>", False),
])
def test_sg010_so_dentro_do_jinja(projeto, html, acusa):
    raiz = projeto({"templates/a.html": html + "\n"})
    assert ("SG010" in regras(rodar_custom(raiz))) is acusa
