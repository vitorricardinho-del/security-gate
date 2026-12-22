"""
Alarmes falsos achados no benchmark da v5.13 (apps reais baixados do GitHub).
Cada teste reproduz o caso mínimo e o caso parecido que continua sendo acusado.
"""

import time

import pytest
from conftest import regras, rodar_custom

import security_gate as sg

XSS_E_EVAL = "el.innerHTML = dado;\neval(texto);\n"


# --- bibliotecas de terceiros copiadas para o projeto ---------------------- #
@pytest.mark.parametrize("caminho, texto", [
    ("static/jquery/jquery.js", XSS_E_EVAL),                      # nome conhecido
    ("static/js/materialize.js", XSS_E_EVAL),
    ("assets/vendor/chart/raphael-min.js", XSS_E_EVAL),           # -min.js e vendor/
    ("public/vendor/qualquer.js", XSS_E_EVAL),                    # pasta vendor/
    ("static/lib.js", "/*!\n * MinhaLib v1.2.3\n */\n" + XSS_E_EVAL),  # banner de licença
    ("static/loader.js", "(function(){" + "a.innerHTML=b;eval(c);" * 80 + "})();\n"),  # minificado
    ("static/closure.js", ("K.f=function(b){a.innerHTML=b;eval(c);" + "x" * 300 + "};\n") * 30),
])
def test_biblioteca_de_terceiros_nao_gera_ruido(projeto, caminho, texto):
    assert rodar_custom(projeto({caminho: texto})) == []


def test_codigo_do_app_continua_acusado(projeto):
    raiz = projeto({"static/js/app.js": XSS_E_EVAL, "src/lib/util.js": XSS_E_EVAL})
    achados = rodar_custom(raiz)
    assert regras(achados) == {"SG033", "SG034"} and len(achados) == 4


def test_segredo_em_biblioteca_continua_acusado(projeto):
    chave = "AIzaSyA1234567890abcdefghijklmnopqrstuv"  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    raiz = projeto({"static/jquery.js": f"var k = '{chave}';\n"})
    assert regras(rodar_custom(raiz)) == {"SG011"}


def test_eh_biblioteca():
    assert sg._eh_biblioteca("a/jquery-3.3.1.js", "jquery-3.3.1.js", ["x"])
    assert sg._eh_biblioteca("a/bootstrap.bundle.js", "bootstrap.bundle.js", ["x"])
    assert not sg._eh_biblioteca("src/app.js", "app.js", ["const a = 1;"])
    assert not sg._eh_biblioteca("templates/base.html", "base.html", ["<p>" * 600])


# --- eval() citado no texto de uma página HTML ----------------------------- #
def test_eval_no_texto_do_html_nao_e_codigo(projeto):
    html = ("<p>Não use <code>eval()</code> para ler dados.</p>\n"
            "<pre>var x = eval(req.body.x);</pre>\n")
    assert rodar_custom(projeto({"views/tutorial.html": html})) == []


@pytest.mark.parametrize("html, linha", [
    ("<p>oi</p>\n<script>\n  eval(location.hash);\n</script>\n", 3),
    ("<script>eval(x)</script>\n", 1),
    ('<button onclick="eval(this.value)">x</button>\n', 1),
])
def test_eval_dentro_de_script_no_html_continua(projeto, html, linha):
    (a,) = rodar_custom(projeto({"index.html": html}))
    assert (a.rule, a.line) == ("SG034", linha)


def test_eval_em_js_do_servidor_continua(projeto):
    raiz = projeto({"app/routes/contributions.js": "const t = eval(req.body.preTax);\n"})
    assert regras(rodar_custom(raiz)) == {"SG034"}


# --- render_template_string: a definição da função não é uso --------------- #
def test_definicao_de_render_template_string_nao_acusa(projeto):
    texto = "def render_template_string(source, **context):\n    return source\n"
    assert rodar_custom(projeto({"templating.py": texto})) == []


def test_uso_de_render_template_string_continua(projeto):
    raiz = projeto({"app.py": "from flask import render_template_string\n"
                              "x = render_template_string(modelo)\n"})
    assert regras(rodar_custom(raiz)) == {"SG006"}


# --- SECRET_KEY em teste ---------------------------------------------------- #
def test_secret_key_em_arquivo_de_teste_vira_low(projeto):
    (a,) = rodar_custom(projeto({"tests/conftest.py": "app.config['SECRET_KEY'] = 'test key'\n"}))
    assert a.rule == "SG002" and a.severity == "LOW" and "teste" in a.message


def test_chave_de_servico_em_teste_continua_grave(projeto):
    chave = "AIzaSyA1234567890abcdefghijklmnopqrstuv"  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    (a,) = rodar_custom(projeto({"tests/test_api.py": f"KEY = '{chave}'\n"}))
    assert a.rule == "SG011" and a.severity != "LOW"


# --- pasta env/ de configuração não é virtualenv ----------------------------- #
SEGREDO_JS = 'module.exports = { cookieSecret: "session_cookie_secret_key_here" };\n'


def test_pasta_env_de_config_e_lida(projeto):
    raiz = projeto({"config/env/all.js": SEGREDO_JS})
    assert regras(rodar_custom(raiz)) == {"SG055"}


def test_virtualenv_chamado_env_continua_pulado(projeto):
    raiz = projeto({"env/pyvenv.cfg": "home = x\n", "env/lib/site.py": "DEBUG = True\n",
                    "env/Lib/x.js": SEGREDO_JS})
    assert rodar_custom(raiz) == []


def test_pasta_env_no_modo_changed(projeto):
    raiz = projeto({"config/env/all.js": SEGREDO_JS, "env/pyvenv.cfg": "home = x\n",
                    "env/x.js": SEGREDO_JS})
    ctx = sg.ScanContext(root=str(raiz), changed=["config/env/all.js", "env/x.js"])
    assert [(f.rule, f.file) for f in sg.run_custom(ctx)] == [("SG055", "config/env/all.js")]


# --- --only com vírgula ------------------------------------------------------ #
def test_only_aceita_virgula(cli, projeto):
    raiz = projeto({"app.py": "x = 1\n"})
    r = cli(raiz, "--only", "custom,bandit", "--no-config")
    assert "desconhecido" not in r.stdout + r.stderr
    assert "custom" in r.stdout


# --- SG033: só textos fixos, com ternário ou soma ---------------------------- #
@pytest.mark.parametrize("js", [
    "el.innerHTML = ok ? '<b>sim</b>' : '<b>não</b>';\n",
    "el.innerHTML = lista.includes(x) && n > 0 ? \"a\" : 'b';\n",
    "el.innerHTML = tipo === 'x' ? 'a' : tipo === 'y' ? 'b' : '';\n",
    "el.innerHTML = o?.ok ? `a` : `b`;\n",
    "el.innerHTML = '<ul>' + '<li>a</li>' + '</ul>';\n",
    "el.innerHTML = ok\n  ? '<b>sim</b>'\n  : '<b>não</b>';\n",
    "el.innerHTML =\n  '<ul>'\n  + '</ul>';\n",
    "el.insertAdjacentHTML('beforeend', ok ? '<i></i>' : '<b></b>');\n",
])
def test_innerhtml_so_com_texto_fixo(projeto, js):
    assert rodar_custom(projeto({"app.js": js})) == []


@pytest.mark.parametrize("js", [
    "el.innerHTML = ok ? '<b>sim</b>' : nome;\n",
    "el.innerHTML = ok ? nome : '<b>não</b>';\n",
    "el.innerHTML = ok ? '<b>' + nome : 'x';\n",
    "el.innerHTML = ok ? 'x' : '<b>' + nome;\n",
    "el.innerHTML = nome + (ok ? 'a' : 'b');\n",
    "el.innerHTML = (ok ? 'a' : 'b') + nome;\n",
    "el.innerHTML = ok ? `<b>${nome}</b>` : '';\n",
    "el.innerHTML = nome + \" ? 'a' : 'b';\";\n",
    "el.innerHTML = '<b>' + nome + '</b>';\n",
    "el.innerHTML = ok\n  ? '<b>sim</b>'\n  : nome;\n",
    "el.innerHTML = '<b>'\n  + nome;\n",
    "el.insertAdjacentHTML('beforeend', ok ? nome : '');\n",
])
def test_innerhtml_com_dado_dinamico_continua(projeto, js):
    assert regras(rodar_custom(projeto({"app.js": js}))) == {"SG033"}


def test_innerhtml_linha_enorme_nao_trava():
    rx = next(r["re"] for r in sg.LINE_RULES if r["id"] == "SG033")
    inicio = time.perf_counter()
    for meio in ("a ? 'b' : ", "(a", "a?.b ", "'x' + ", "((a) "):
        assert rx.search("el.innerHTML = " + meio * 3000 + "z")
    assert time.perf_counter() - inicio < 5


# --- variável `sh` que não é a biblioteca de comandos (semgrep) ------------ #
SH = "python.sh.security.string-concat.string-concat"
USO_SH = "\ndef f(sh, x):\n    return sh.get(f'{x}id')\n"


def _achados_sh(caminho, check_id=SH):
    return sg.parse_semgrep_json({"results": [
        {"check_id": check_id, "path": str(caminho), "start": {"line": 3},
         "extra": {"severity": "ERROR", "message": "sh"}}]})


@pytest.mark.parametrize("inicio", [
    "",
    "import os\nimport shutil\nfrom shlex import quote\n",
    "from lxml import etree\nfor sh in etree.parse('a.xml').getroot():\n    sh.get(f'{1}id')\n",
    "import importlib\nimportlib.import_module('json')\n",
    "# import sh\ntexto = 'import sh'\n",
])
def test_variavel_sh_sem_a_biblioteca_nao_acusa(projeto, inicio):
    assert _achados_sh(projeto({"app.py": inicio + USO_SH}) / "app.py") == []


@pytest.mark.parametrize("inicio", [
    "import sh\n",
    "import os, sh\n",
    "import sh as comandos\n",
    "import plumbum as sh\n",
    "from sh import git\n",
    "from sh.contrib import git\n",
    "from ferramentas import sh\n",
    "from ferramentas import comandos as sh\n",
    "from ferramentas import *\n",
    "try:\n    import sh\nexcept ImportError:\n    sh = None\n",
    "def g():\n    import sh\n    sh.ls(f'{1}')\n",
    "sh = __import__('sh')\n",
    "import importlib\nsh = importlib.import_module('sh')\n",
    "import importlib\nsh = importlib.import_module(nome)\n",
    "isto não é python (\n",
])
def test_biblioteca_sh_ou_duvida_continua_acusada(projeto, inicio):
    (achado,) = _achados_sh(projeto({"app.py": inicio + USO_SH}) / "app.py")
    assert achado.severity == "HIGH"


def test_sh_arquivo_que_nao_abre_continua_acusado(tmp_path):
    assert len(_achados_sh(tmp_path / "sumiu.py")) == 1


def test_outra_regra_no_mesmo_arquivo_continua(projeto):
    arq = projeto({"app.py": USO_SH}) / "app.py"
    assert len(_achados_sh(arq, "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true")) == 1
