"""Regras próprias (scanner custom): cada uma acusa o erro e NÃO acusa o código certo."""

import base64

import pytest
from conftest import regras, rodar_custom

import security_gate as sg


def _jwt(role: str) -> str:
    corpo = base64.urlsafe_b64encode(f'{{"role":"{role}"}}'.encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{corpo}.assinatura"


# (regra, arquivo, código que DEVE acusar, código correto que NÃO deve acusar)
CASOS = [
    ("SG001", "app.py", "app.run(debug=True)\n",
     "app.run(debug=os.getenv('FLASK_DEBUG') == '1')\n"),
    ("SG001", "config.py", "DEBUG = True\n", "DEBUG = False\n"),
    ("SG002", "app.py", "app.secret_key = 'abcd1234'\n",
     "app.secret_key = os.environ['SECRET_KEY']\n"),
    ("SG002", "config.py", "app.config['SECRET_KEY'] = 'super-secreta'\n",
     "app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')\n"),
    ("SG003", "db.py", "sb = create_client('https://x.supabase.co', 'eyJhbGciOiJIUzI1NiJ9.x.y')\n",  # gate: ignore SG003 (chave falsa de propósito: o teste prova que a regra pega)
     "sb = create_client(os.getenv('SUPABASE_URL'), os.getenv('SUPABASE_KEY'))\n"),
    ("SG004", "db.py", 'cur.execute(f"SELECT * FROM u WHERE id = {uid}")\n',
     'cur.execute("SELECT * FROM u WHERE id = ?", (uid,))\n'),
    ("SG004", "db.py", 'cur.execute("SELECT * FROM u WHERE n = \'%s\'" % nome)\n',
     'cur.execute("SELECT * FROM u WHERE n = %s", (nome,))\n'),
    ("SG005", "views.py", "return render_template_string('<p>' + nome + '</p>')\n",
     "return render_template('pagina.html', nome=nome)\n"),
    ("SG006", "views.py", "return render_template_string(MODELO)\n",
     "return render_template('pagina.html')\n"),
    ("SG007", "app.py", "CORS(app)\n", "CORS(app, origins=['https://meusite.com'])\n"),
    ("SG008", "config.py", "SESSION_COOKIE_SECURE = False\n", "SESSION_COOKIE_SECURE = True\n"),
    ("SG009", "api.py", "requests.get(url, verify=False)\n", "requests.get(url, timeout=10)\n"),
    ("SG010", "templates/a.html", "<div>{{ texto|safe }}</div>\n", "<div>{{ texto }}</div>\n"),
    ("SG010", "templates/b.html", "<div>{{ x | tojson }}{{ y|safe }}</div>\n",
     "<script>var d = {{ dados | tojson | safe }};</script>\n"),
    ("SG011", "ia.py", "CHAVE = 'AIzaSyA1234567890abcdefghijklmnopqrstuv'\n",  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
     "CHAVE = os.getenv('GEMINI_API_KEY')\n"),
    ("SG011", "static/ia.js", "const k = 'sk-proj-abcdefghijklmnopqrstuvwx';\n",  # gate: ignore SG011 (chave falsa de propósito: o teste prova que a regra pega)
     "const k = await buscarChaveDoBackend();\n"),
    ("SG012", "static/db.js", "// usar a service_role aqui\nconst modo = 'service_role';\n",
     "const modo = 'anon';\n"),
    ("SG013", "static/db.js", f"const key = '{_jwt('service_role')}';\n",
     f"const key = '{_jwt('anon')}';\n"),
    ("SG016", "ops.py", 'os.system(f"ping {host}")\n',
     "subprocess.run(['ping', host], check=True)\n"),
    ("SG016", "ops.py", "subprocess.run('ls ' + pasta, shell=True)\n",
     "subprocess.run(['ls', pasta])\n"),
    ("SG016", "ops.py", "out = os.popen('cat ' + nome).read()\n",
     "out = Path(nome).read_text()\n"),
    ("SG017", "calc.py", "return str(eval(request.args['conta']))\n",
     "return str(ast.literal_eval(request.args['conta']))\n"),
    ("SG018", "api.py", "obj = pickle.loads(request.data)\n", "obj = json.loads(request.data)\n"),
    ("SG018", "cfg.py", "cfg = yaml.load(f)\n", "cfg = yaml.safe_load(f)\n"),
    ("SG018", "cfg.py", "cfg = yaml.load(f, Loader=yaml.FullLoader)\n",
     "cfg = yaml.load(f, Loader=yaml.SafeLoader)\n"),
    ("SG053", "app/data/dao.js", "return {$where: `this.userId == ${id} && this.n > '${t}'`};\n",
     "return {userId: Number(id), n: {$gt: Number(t)}};\n"),
    ("SG053", "dao.js", "q = { '$where': 'this.nome == \"' + nome + '\"' };\n",
     "q = { nome: String(nome) };\n"),
    ("SG054", "server.js", "swig.setDefaults({ autoescape: false });\n",
     "swig.setDefaults({ autoescape: true });\n"),
    ("SG054", "app.py", "setup_jinja(app, loader=loader, autoescape=False)\n",
     "env = Environment(loader=loader, autoescape=select_autoescape())\n"),
    ("SG055", "config/env/all.js", 'cookieSecret: "session_cookie_secret_key_here",\n',
     "cookieSecret: process.env.COOKIE_SECRET,\n"),
    ("SG055", "server.ts", "const JWT_SECRET = 'minha-chave-123';\n",
     "const JWT_SECRET = process.env.JWT_SECRET!;\n"),
    ("SG019", "auth.py", "jwt.decode(t, options={'verify_signature': False})\n",
     "jwt.decode(t, CHAVE, algorithms=['HS256'])\n"),
    ("SG019", "auth.py", "jwt.decode(t, CHAVE, algorithms=['none'])\n",
     "jwt.decode(t, CHAVE, algorithms=['RS256'])\n"),
    ("SG020", "views.py", "return redirect(request.args.get('next'))\n",
     "return redirect(url_for('inicio'))\n"),
    ("SG021", "arq.py", "return send_file(request.args['arquivo'])\n",
     "return send_from_directory(PASTA, secure_filename(request.args['arquivo']))\n"),
    ("SG021", "arq.py", "with open(request.args.get('p')) as f:\n",
     "with open(CAMINHO_FIXO) as f:\n"),
    ("SG021", "arq.py", "caminho = os.path.join(PASTA, request.form['nome'])\n",
     "caminho = os.path.join(PASTA, secure_filename(request.form['nome']))\n"),
    ("SG022", "up.py", "arquivo.save(os.path.join(PASTA, arquivo.filename))\n",
     "arquivo.save(os.path.join(PASTA, secure_filename(arquivo.filename)))\n"),
]


@pytest.mark.parametrize(("regra", "arquivo", "ruim", "bom"), CASOS,
                         ids=[f"{c[0]}-{i}" for i, c in enumerate(CASOS)])
def test_regra_acusa_o_erro_e_libera_o_correto(projeto, tmp_path, regra, arquivo, ruim, bom):
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    raiz = projeto({arquivo: ruim})
    assert regra in regras(rodar_custom(raiz)), f"{regra} deveria acusar: {ruim!r}"

    (raiz / arquivo).write_text(bom, encoding="utf-8")
    assert regra not in regras(rodar_custom(raiz)), f"{regra} não deveria acusar: {bom!r}"


def test_sg005_grave_nao_vira_sg006_duplicado(projeto):
    raiz = projeto({"v.py": "render_template_string(f'<p>{nome}</p>')\n"})
    achados = regras(rodar_custom(raiz))
    assert "SG005" in achados and "SG006" not in achados


def test_sg014_env_fora_do_gitignore(projeto):
    raiz = projeto({".env": "X=1\n", "app.py": "x = 1\n"})
    assert "SG014" in regras(rodar_custom(raiz))
    (raiz / ".gitignore").write_text("venv/\n.env\n", encoding="utf-8")
    assert "SG014" not in regras(rodar_custom(raiz))


def test_sg014_sem_env_nao_acusa(projeto):
    raiz = projeto({"app.py": "x = 1\n"})
    assert "SG014" not in regras(rodar_custom(raiz))


@pytest.mark.parametrize(("codigo", "acusa"), [
    ("@app.route('/admin')\ndef a():\n    pass\n", True),
    ("@bp.get('/painel/admin/usuarios')\ndef a():\n    pass\n", True),
    ("@app.route('/admin')\n@login_required\ndef a():\n    pass\n", False),
    ("@app.route('/admin')\n@admin_required\ndef a():\n    pass\n", False),
    ("@app.route('/sobre')\ndef a():\n    pass\n", False),
])
def test_sg015_rota_admin(projeto, codigo, acusa):
    raiz = projeto({"rotas.py": codigo})
    assert ("SG015" in regras(rodar_custom(raiz))) is acusa


def test_linha_comentada_nao_conta(projeto):
    raiz = projeto({"app.py": "# app.run(debug=True)\n", "static/a.js": "// eval(request.x)\n"})
    assert not rodar_custom(raiz)


def test_chave_em_comentario_continua_vazada(projeto):
    raiz = projeto({"static/a.js": "// const k = 'AIzaSyA1234567890abcdefghijklmnopqrstuv'\n"})  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    assert regras(rodar_custom(raiz)) == {"SG011"}


def test_pastas_de_terceiros_e_o_proprio_gate_sao_ignorados(projeto):
    raiz = projeto({
        "venv/lib/x.py": "app.run(debug=True)\n",
        "node_modules/p/i.js": "const k = 'service_role';\n",
        "security_gate.py": "app.run(debug=True)\n",
        "app.py": "x = 1\n",
    })
    assert not rodar_custom(raiz)


def test_disable_desliga_regra(projeto):
    raiz = projeto({"app.py": "app.run(debug=True)\n"})
    sg._CUSTOM_DISABLED.add("SG001")
    assert "SG001" not in regras(rodar_custom(raiz))


def test_linha_do_achado_esta_certa(projeto):
    raiz = projeto({"app.py": "import os\n\n\napp.run(debug=True)\n"})
    (achado,) = [f for f in rodar_custom(raiz) if f.rule == "SG001"]
    assert achado.line == 4 and achado.file == "app.py" and achado.fix


def _sg(raiz, regra):
    return [f for f in rodar_custom(raiz) if f.rule == regra]


@pytest.mark.parametrize(("codigo", "linhas"), [
    # debug=True numa linha separada (formato do black)
    ("app.run(\n    host='0.0.0.0',\n    debug=True,\n)\n", [1]),
    ("if __name__ == '__main__':\n    app.run(host='0.0.0.0',\n            debug=True)\n", [2]),
    # chamada de uma linha: só a regra de linha acusa, sem duplicar
    ("app.run(debug=True)\n", [1]),
    # corretos
    ("app.run(\n    host='0.0.0.0',\n    debug=False,\n)\n", []),
    ("app.run(\n    # debug=True,\n    port=5000,\n)\n", []),
    ("app.run(\n    port=5000,\n)\nconfig = dict(debug=True)\n", []),
])
def test_sg001_chamada_em_varias_linhas(projeto, codigo, linhas):
    raiz = projeto({"app.py": codigo})
    assert [f.line for f in _sg(raiz, "SG001")] == linhas


@pytest.mark.parametrize(("codigo", "linhas"), [
    ('q = f"SELECT * FROM u WHERE id = {uid}"\ncur.execute(q)\n', [2]),
    ('sql = "SELECT * FROM u WHERE n = \'%s\'" % nome\ncur.execute(sql, ())\n', [2]),
    ('q = "SELECT * FROM u WHERE n = \'" + nome + "\'"\ndb.execute(q).fetchall()\n', [2]),
    ('q = "SELECT * FROM u WHERE 1=1"\nq += " AND n = \'" + nome + "\'"\ncur.execute(q)\n', [3]),
    ('q = f"SELECT * FROM u"\nq += f" WHERE n = \'{nome}\'"\ncur.executemany(q, x)\n', [3]),
    # corretos
    ('q = "SELECT * FROM u WHERE id = ?"\ncur.execute(q, (uid,))\n', []),
    ('q = f"SELECT * FROM u"\ncur.execute(q)\n', []),  # f-string sem variável
    ('q = f"SELECT * FROM u WHERE id = {uid}"\nq = "SELECT 1 FROM u"\ncur.execute(q)\n', []),
    ('msg = f"oi {nome}"\ncur.execute(msg)\n', []),  # não é SQL
    # o mesmo SQL executado várias vezes: um achado só
    ('q = f"SELECT * FROM u WHERE id = {i}"\ncur.execute(q)\ncur.execute(q)\n', [2]),
    # remontado depois: acusa de novo
    ('q = f"SELECT * FROM u WHERE id = {i}"\ncur.execute(q)\n'
     'q = f"DELETE FROM u WHERE id = {i}"\ncur.execute(q)\n', [2, 4]),
])
def test_sg004_sql_montado_em_variavel(projeto, codigo, linhas):
    raiz = projeto({"db.py": codigo})
    assert [f.line for f in _sg(raiz, "SG004")] == linhas


def test_sg004_indireto_diz_onde_o_sql_foi_montado(projeto):
    raiz = projeto({"db.py": 'x = 1\nq = f"DELETE FROM u WHERE id = {i}"\ncur.execute(q)\n'})
    (achado,) = _sg(raiz, "SG004")
    assert achado.line == 3 and "linha 2" in achado.message and achado.fix


def test_disable_desliga_checagens_de_varias_linhas(projeto):
    raiz = projeto({"app.py": "app.run(\n    debug=True,\n)\n",
                    "db.py": 'q = f"SELECT * FROM u WHERE id = {i}"\ncur.execute(q)\n'})
    sg._CUSTOM_DISABLED.update({"SG001", "SG004"})
    assert not rodar_custom(raiz)


def test_jwt_decode_verify_false_e_sg019_e_nao_sg009(projeto):
    raiz = projeto({"auth.py": "jwt.decode(t, verify=False)\n"})
    achados = regras(rodar_custom(raiz))
    assert "SG019" in achados and "SG009" not in achados


def test_sg018_yaml_load_do_ruamel_nao_acusa(projeto):
    raiz = projeto({
        "ruamel_ok.py": "from ruamel.yaml import YAML\nyaml = YAML(typ='safe')\ncfg = yaml.load(f)\n",
        "pyyaml.py": "import yaml\ncfg = yaml.load(f)\n",
        "pickle_ruamel.py": "import ruamel.yaml\nobj = pickle.loads(request.data)\n",
    })
    achados = {(f.file, f.rule) for f in rodar_custom(raiz)}
    assert ("pyyaml.py", "SG018") in achados
    assert ("ruamel_ok.py", "SG018") not in achados
    assert ("pickle_ruamel.py", "SG018") in achados  # o pickle continua valendo


def test_urlopen_nao_e_path_traversal(projeto):
    raiz = projeto({"a.py": "urlopen(request.args['u'])\n"})
    assert "SG021" not in regras(rodar_custom(raiz))


def test_list_rules_sem_regra_repetida(capsys):
    sg.list_rules()
    linhas = [x for x in capsys.readouterr().out.splitlines() if x.strip().startswith("SG018")]
    assert len(linhas) == 1


def test_list_rules_cobre_todas_as_regras():
    ids_linha = {r["id"] for r in sg.LINE_RULES}
    extras = {"SG013", "SG014", "SG015", "SG023", "SG024", "SG025", "SG026", "SG027",
              "SG028", "SG029", "SG030", "SG036", "SG038", "SG042", "SG043", "SG044",
              "SG045", "SG046", "SG047", "SG048", "SG049", "SG050",
              "SG051", "SG052", "SG056", "SG057", "SG058"}
    assert ids_linha | extras == set(sg.RULE_INFO)
