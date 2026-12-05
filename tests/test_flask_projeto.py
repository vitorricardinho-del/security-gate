"""Regras de Flask que olham o projeto todo: CSRF (SG028), login (SG029), cabeçalhos (SG030)."""

import pytest
from conftest import regras, rodar_custom

import security_gate as sg

APP = '''from flask import Flask, session, request
app = Flask(__name__)


@app.route("/login", methods=["GET", "POST"])
def login():
    session["user"] = request.form["u"]
    return "ok"


@app.route("/salvar", methods=["POST"])
def salvar():
    if not session.get("user"):
        return "nao", 401
    return "salvo"


@app.route("/")
def index():
    return "oi"
'''


def _achados(projeto, arquivos):
    return [f for f in rodar_custom(projeto(arquivos)) if f.rule in {"SG028", "SG029", "SG030"}]


def test_app_sem_nenhuma_protecao(projeto):
    achados = {f.rule: f for f in _achados(projeto, {"app.py": APP})}
    assert set(achados) == {"SG028", "SG029", "SG030"}
    assert achados["SG028"].line == 2 and "2 rota(s)" in achados["SG028"].message
    assert achados["SG029"].line == 5 and "'/login'" in achados["SG029"].message
    assert achados["SG030"].severity == "LOW"


@pytest.mark.parametrize("protecao", [
    "from flask_wtf.csrf import CSRFProtect\nCSRFProtect(app)\n",
    "csrf.init_app(app)\n",
    "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\n",
    'app.config.update(SESSION_COOKIE_SAMESITE="Strict")\n',
])
def test_csrf_protegido_em_outro_arquivo(projeto, protecao):
    rs = regras(_achados(projeto, {"app.py": APP, "seguranca.py": protecao}))
    assert "SG028" not in rs


def test_samesite_none_nao_protege(projeto):
    rs = regras(_achados(projeto, {"app.py": APP + "app.config['SESSION_COOKIE_SAMESITE'] = 'None'\n"}))
    assert "SG028" in rs


def test_api_sem_sessao_nao_pede_csrf(projeto):
    api = APP.replace('session["user"] = request.form["u"]', 'token = criar_token()') \
             .replace('if not session.get("user"):', 'if not token_valido(request):')
    assert "SG028" not in regras(_achados(projeto, {"app.py": api}))


def test_so_rotas_get_nao_pedem_csrf(projeto):
    so_get = 'from flask import Flask, session\napp = Flask(__name__)\n\n' \
             '@app.route("/")\ndef i():\n    return session.get("x", "")\n'
    assert "SG028" not in regras(_achados(projeto, {"app.py": so_get}))


@pytest.mark.parametrize("extra", [
    "from flask_limiter import Limiter\nlimiter = Limiter(app)\n",
])
def test_login_com_limiter(projeto, extra):
    assert "SG029" not in regras(_achados(projeto, {"app.py": APP, "limite.py": extra}))


def test_login_com_contador_proprio(projeto):
    app = APP.replace('    session["user"] = request.form["u"]',
                      '    if tentativas_falhas(request.remote_addr) > 5:\n        return "bloqueado", 429\n'
                      '    session["user"] = request.form["u"]')
    assert "SG029" not in regras(_achados(projeto, {"app.py": app}))


@pytest.mark.parametrize("rota", [
    '@bp.post("/entrar")\ndef entrar():',
    '@app.route("/api/auth", methods=("POST",))\ndef autenticar():',
    '@app.route("/x", methods=["POST"])\ndef do_login():',
])
def test_variacoes_de_rota_de_login(projeto, rota):
    codigo = f"from flask import session\n\n{rota}\n    session['u'] = 1\n    return ''\n"
    assert "SG029" in regras(_achados(projeto, {"rotas.py": codigo}))


def test_login_so_get_nao_acusa(projeto):
    codigo = '@app.route("/login")\ndef login():\n    return render_template("login.html")\n'
    assert "SG029" not in regras(_achados(projeto, {"rotas.py": codigo}))


@pytest.mark.parametrize("onde, texto", [
    ("app.py", "Talisman(app)\n"),
    ("app.py", "@app.after_request\ndef h(r):\n    r.headers['X-Frame-Options'] = 'DENY'\n    return r\n"),
    ("templates/base.html", '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">\n'),
])
def test_cabecalhos_ok(projeto, onde, texto):
    arquivos = {"app.py": APP + (texto if onde == "app.py" else "")}
    if onde != "app.py":
        arquivos[onde] = texto
    assert "SG030" not in regras(_achados(projeto, arquivos))


def test_arquivos_de_teste_nao_contam(projeto):
    assert _achados(projeto, {"tests/test_app.py": APP, "test_x.py": APP}) == []


def test_desligar_regras(projeto):
    sg._CUSTOM_DISABLED.update({"SG028", "SG029", "SG030"})
    assert _achados(projeto, {"app.py": APP}) == []


def test_modo_changed_le_o_projeto_todo(projeto):
    raiz = projeto({"app.py": APP, "seguranca.py": "CSRFProtect(app)\nTalisman(app)\n"})
    ctx = sg.ScanContext(root=str(raiz), changed=["app.py"])
    assert regras(sg.run_custom(ctx)) & {"SG028", "SG030"} == set()
