"""--lang en: todo texto para o usuário tem tradução, e o resultado não muda."""

import ast
import json
import re
import string
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

import pytest

import security_gate as sg
from conftest import SCRIPT

# Português que não pode sobrar na saída em inglês
PT_RE = re.compile(r"[ãõçáéíóúâêôà]|\b(não|achados?|arquivos?|regras?|corrija|pastas?|projeto|"
                   r"tabelas?|nenhum|bloque\w*|falta|rode|desde)\b", re.I)


@pytest.fixture
def ingles():
    sg.set_lang("en")
    yield
    sg.set_lang("pt")


def _chaves_necessarias() -> set[str]:
    """Literais de T()/M(), mensagens/dicas fixas dos achados e textos das regras."""
    arvore = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    auto_teste = next(n for n in ast.walk(arvore)
                      if isinstance(n, ast.FunctionDef) and n.name == "_self_test_body")
    pular = {id(x) for x in ast.walk(auto_teste)}

    def literal(n):
        try:
            v = ast.literal_eval(n)
        except (ValueError, TypeError, SyntaxError):
            return None
        return v if isinstance(v, str) and v.strip() else None

    chaves = set()
    for n in ast.walk(arvore):
        if id(n) in pular or not isinstance(n, ast.Call):
            continue
        nome = getattr(n.func, "id", None) or getattr(n.func, "attr", "")
        if nome in ("T", "M") and n.args and literal(n.args[0]):
            chaves.add(literal(n.args[0]))
        if nome in ("Finding", "_achado", "add"):
            for kw in n.keywords:
                if kw.arg in ("message", "fix") and literal(kw.value):
                    chaves.add(literal(kw.value))
            for a in n.args:
                s = literal(a)
                if s and len(s) > 12 and " " in s:
                    chaves.add(s)
    for r in sg.LINE_RULES:
        chaves |= {r["msg"], r["fix"]}
    chaves |= {msg for _, msg in sg.RULE_INFO.values()}
    for r in sg.TAINT_RULES:
        chaves |= {r["message"], r["metadata"]["fix"]}
    chaves |= set(sg.SEV_LABEL_PT.values())
    return chaves


def test_todo_texto_tem_traducao_e_nada_sobra():
    necessarias = _chaves_necessarias()
    assert sorted(necessarias - set(sg._EN)) == [], "faltam traduções"
    assert sorted(set(sg._EN) - necessarias) == [], "tradução de texto que não existe mais"


def _campos(s: str) -> set[str]:
    return {c for _, c, _, _ in string.Formatter().parse(s) if c}


def test_traducao_tem_os_mesmos_campos():
    # textos fixos das regras nunca passam por .format(): só os de T()/M() importam
    fixos = {r["msg"] for r in sg.LINE_RULES} | {r["fix"] for r in sg.LINE_RULES}
    fixos |= {r["message"] for r in sg.TAINT_RULES} | {r["metadata"]["fix"] for r in sg.TAINT_RULES}
    for pt, en in sg._EN.items():
        if pt in fixos or "{{" in pt or "${" in pt:
            continue
        assert _campos(pt) == _campos(en), pt


def test_mensagem_montada_em_pedacos_traduz_cada_um(ingles):
    msg = sg.M("{pacote} {versao}: {vid} — dependência vulnerável", pacote="flask",
               versao="0.12", vid="PYSEC-1") + sg.M(" (indireta)")
    assert str(msg) == "flask 0.12: PYSEC-1 — dependência vulnerável (indireta)"
    assert sg.traduzir(msg) == "flask 0.12: PYSEC-1 — vulnerable dependency (transitive)"
    texto_cru = "pkg 1.0 (PyPI): GHSA-x" + sg.M(" (indireta)") + " — resumo do OSV"
    assert sg.traduzir(texto_cru) == "pkg 1.0 (PyPI): GHSA-x (transitive) — resumo do OSV"


def test_portugues_continua_padrao():
    assert sg.T("PASSOU") == "PASSOU"
    assert sg.traduzir(sg.M("segredo exposto: {regra}", regra="x")) == "segredo exposto: x"


PROJETO_VULNERAVEL = {
    "app.py": ("from flask import Flask, request, render_template_string\n"
               "app = Flask(__name__)\napp.secret_key = 'abc123segredo'\n\n"  # gate: ignore generic-api-key (chave falsa de propósito: o teste prova que a regra pega)
               "@app.route('/admin')\ndef admin():\n"
               "    return render_template_string('<h1>' + request.args['x'] + '</h1>')\n\n"
               "@app.route('/login', methods=['POST'])\ndef login():\n"
               "    cur.execute(f\"SELECT * FROM u WHERE n = '{request.form['n']}'\")\n\n"
               "app.run(debug=True)\n"),
    "Dockerfile": "FROM python\nENV API_KEY=abc123\n",
    "migrations/001.sql": ("create table public.perfis (id int);\n"
                           "create policy p on fotos for select to anon using (true);\n"),
    ".github/workflows/ci.yml": ("jobs:\n  t:\n    steps:\n      - uses: foo/bar@v1\n"
                                 "      - run: echo ${{ github.event.issue.title }}\n"),
    "web/app.js": ("el.innerHTML = resposta.texto;\nlocalStorage.setItem('token', t);\n"
                   "window.postMessage(x, '*');\n"),
    ".env": "SECRET=x\n",
}


def test_saida_inteira_em_ingles(cli, projeto, tmp_path):
    raiz = projeto(PROJETO_VULNERAVEL)
    saidas = {n: tmp_path / n for n in ("r.md", "r.html", "ai.txt", "r.sarif", "r.json")}
    r = cli(raiz, "--only", "custom", "--lang", "en", "--no-gitignore", "--no-config",
            "--report-md", saidas["r.md"], "--report-html", saidas["r.html"],
            "--ai-prompt", saidas["ai.txt"], "--sarif", saidas["r.sarif"],
            "--report-json", saidas["r.json"])
    assert r.returncode == 1 and "RESULT:" in r.stdout and "FAILED" in r.stdout
    textos = {"terminal": r.stdout}
    for nome, caminho in saidas.items():
        t = caminho.read_text(encoding="utf-8")
        if nome == "r.html":
            t = re.sub(r"<style>.*?</style>|<script>.*?</script>", "", t, flags=re.S)
            t = re.sub(r"<[^>]+>", " ", t)
        if nome == "r.json":
            dados = json.loads(t)
            assert dados["result"] == "FAILED" and dados["idioma"] == "en"
            t = "\n".join(f"{a['message']} {a['fix']}" for a in dados["achados"])
        textos[nome] = t
    for nome, t in textos.items():
        sobras = [linha for linha in t.splitlines() if PT_RE.search(linha)]
        assert sobras == [], f"português em {nome}: {sobras[:3]}"


def test_mesmos_achados_nos_dois_idiomas(cli, projeto, tmp_path):
    raiz = projeto(PROJETO_VULNERAVEL)
    resultados = {}
    for lang in ("pt", "en"):
        destino = tmp_path / f"{lang}.json"
        cli(raiz, "--only", "custom", "--lang", lang, "--no-gitignore", "--no-config",
            "--report-json", destino)
        dados = json.loads(destino.read_text(encoding="utf-8"))
        resultados[lang] = sorted((a["rule"], a["severity"], a["line"]) for a in dados["achados"])
    assert resultados["pt"] == resultados["en"] and resultados["pt"]


def test_baseline_criado_em_portugues_vale_em_ingles(cli, projeto):
    raiz = projeto(PROJETO_VULNERAVEL)
    assert cli(raiz, "--only", "custom", "--no-gitignore", "--no-config",
               "--baseline-create").returncode == 0
    r = cli(raiz, "--only", "custom", "--no-gitignore", "--no-config", "--lang", "en")
    assert r.returncode == 0, r.stdout
    assert "Already known (baseline, don't fail)" in r.stdout


def test_idioma_pelo_toml_e_pela_variavel(cli, projeto, monkeypatch):
    raiz = projeto({"security_gate.toml": '[gate]\nlang = "en"\n', "app.py": "x = 1\n"})
    assert "RESULT:" in cli(raiz, "--only", "custom").stdout
    assert "RESULTADO:" in cli(raiz, "--only", "custom", "--lang", "pt").stdout  # linha de comando ganha
    monkeypatch.setenv("SECURITY_GATE_LANG", "en")
    assert "RESULT:" in cli(raiz, "--only", "custom", "--no-config").stdout


def test_ajuda_em_ingles(cli):
    r = cli("--lang", "en", "--help")
    assert "message language" in r.stdout and "pasta do projeto" not in r.stdout


def test_init_config_em_ingles(cli, tmp_path):
    assert cli(tmp_path, "--init-config", "--lang", "en").returncode == 0
    texto = (tmp_path / "security_gate.toml").read_text(encoding="utf-8")
    assert tomllib.loads(texto)["gate"]["lang"] == "en"
    assert not PT_RE.search(texto)


def test_init_ci_em_ingles(cli, tmp_path):
    assert cli(tmp_path, "--init-ci", "--lang", "en").returncode == 0
    texto = (tmp_path / ".github" / "workflows" / "security-gate.yml").read_text(encoding="utf-8")
    assert "--lang en" in texto and not PT_RE.search(texto)


def test_regras_de_fluxo_traduzidas(ingles):
    regra = sg.TAINT_RULES[0]
    (f,) = sg.parse_semgrep_json({"results": [{
        "check_id": "x.sg-taint-py-sqli", "path": "a.py", "start": {"line": 1},
        "extra": {"severity": "ERROR", "message": regra["message"],
                  "metadata": regra["metadata"]}}]})
    sg.traduzir_achados([f])
    assert f.message.startswith("SQL injection: request data") and "parameters" in f.fix


def test_list_rules_em_ingles(cli):
    saida = cli("--list-rules", "--lang", "en").stdout
    assert "Built-in rules" in saida and "Data-flow rules" in saida
    assert not [linha for linha in saida.splitlines() if PT_RE.search(linha)]


def test_arquivo_de_modelo_toml_valido_em_portugues():
    assert tomllib.loads(sg.CONFIG_TEMPLATE)["gate"]["fail_on"] == ["HIGH", "CRITICAL"]
    assert Path(SCRIPT).exists()
