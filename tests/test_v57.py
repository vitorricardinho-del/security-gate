"""v5.7: bucket público (SG031), segredo em variável pública (SG032) e menos falso alarme."""

import pytest
from conftest import regras, rodar_custom

import security_gate as sg


# --- SG031: bucket público ------------------------------------------------------ #
@pytest.mark.parametrize("sql, acusa", [
    ("insert into storage.buckets (id, name, public) values ('docs', 'docs', true);", True),
    ("insert into storage.buckets (id, name, public)\nvalues ('a', 'a, b', false), ('b', 'b', true);",
     True),
    ("insert into storage.buckets (id, name, public) values ('docs', 'docs', false);", False),
    ("insert into storage.buckets (id, name) values ('docs', 'docs');", False),
    ("update storage.buckets set public = true where id = 'docs';", True),
    ("update storage.buckets set public = false where id = 'docs';", False),
])
def test_bucket_publico_em_sql(projeto, sql, acusa):
    assert ("SG031" in regras(rodar_custom(projeto({"m.sql": sql + "\n"})))) is acusa


@pytest.mark.parametrize("arquivo, codigo, acusa", [
    ("src/s.js", "await supabase.storage.createBucket('docs', { public: true })\n", True),
    ("src/s.ts", "await supabase.storage.updateBucket('docs', { public: false })\n", False),
    ("s.py", "supabase.storage.create_bucket('docs', options={'public': True})\n", True),
    ("s.py", "supabase.storage.create_bucket('docs')\n", False),
])
def test_bucket_publico_no_codigo(projeto, arquivo, codigo, acusa):
    assert ("SG031" in regras(rodar_custom(projeto({arquivo: codigo})))) is acusa


# --- SG032: segredo em variável pública ----------------------------------------- #
@pytest.mark.parametrize("nome, conteudo, acusa", [
    (".env.local", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJ...\n", True),
    (".env", "VITE_STRIPE_SECRET_KEY=sk_test_x\n", True),
    (".env.production", "REACT_APP_DB_PASSWORD=123\n", True),
    (".env", "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ...\nSUPABASE_SERVICE_ROLE_KEY=eyJ...\n", False),
    (".env", "# NEXT_PUBLIC_SERVICE_ROLE_KEY=nunca faça isso\n", True),  # segredo: lê comentário
    ("src/db.ts", "createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)\n", True),
    ("app/page.tsx", "const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY\n", False),
    ("next.config.js", "env: { SUPABASE_PUBLIC_URL: 'x' }\n", False),
])
def test_segredo_em_variavel_publica(projeto, nome, conteudo, acusa):
    assert ("SG032" in regras(rodar_custom(projeto({nome: conteudo})))) is acusa


def test_env_no_gitignore_ainda_e_lido(projeto):
    """O .env não vai pro git, mas o NEXT_PUBLIC_ dele vai pro navegador no build."""
    raiz = projeto({".gitignore": ".env.local\n", ".env.local": "NEXT_PUBLIC_X_SECRET=1\n"})
    ctx = sg.ScanContext(root=str(raiz), gitignored={".env.local"})
    assert regras(sg.run_custom(ctx)) == {"SG032"}


# --- menos falso alarme ------------------------------------------------------- #
DOC = '''def exemplo():
    """Exemplo do que NÃO fazer:

        app.run(debug=True)
        yaml.load(dados)
        cur.execute("SELECT * FROM t WHERE id = %s" % x)
    """
    return 1
'''


def test_docstring_nao_conta(projeto):
    assert rodar_custom(projeto({"doc.py": DOC})) == []


def test_comentario_no_fim_da_linha_nao_conta(projeto):
    codigo = "x = carregar()  # antes era yaml.load(dados) e debug=True\n"
    assert rodar_custom(projeto({"a.py": codigo})) == []


def test_string_de_verdade_continua_contando(projeto):
    codigo = 'q = f"SELECT * FROM u WHERE id = {uid}"\ncur.execute(q)\n'
    assert regras(rodar_custom(projeto({"a.py": codigo}))) == {"SG004"}


def test_chave_em_docstring_continua_vazada(projeto):
    codigo = '"""Use a chave sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3."""\n'  # gate: ignore SG011 (chave falsa de propósito: o teste prova que a regra pega)
    assert regras(rodar_custom(projeto({"a.py": codigo}))) == {"SG011"}


def test_codigo_que_o_python_nao_entende_continua_analisado(projeto):
    codigo = "def x(:\n    app.run(debug=True)\n"
    assert "SG001" in regras(rodar_custom(projeto({"a.py": codigo})))


def test_mascara_mantem_o_numero_de_linhas():
    texto = 'a = 1  # c\n"""doc\nmais doc\n"""\nb = "x"  # y\n'
    assert sg._py_sem_comentarios(texto) == ["a = 1", "", "", "", 'b = "x"']


@pytest.mark.parametrize("palavra", [
    "asterisk-linking-protocols-exception", "risk-assessment-for-the-whole-project",
])
def test_palavra_com_sk_nao_e_chave(projeto, palavra):
    assert rodar_custom(projeto({"a.json": f'{{"x": "{palavra}"}}\n'})) == []


@pytest.mark.parametrize("codigo", [
    "self._verify = False\n", "def baixar(url, verify=False):\n    pass\n",
])
def test_sg009_sem_falso_alarme(projeto, codigo):
    assert "SG009" not in regras(rodar_custom(projeto({"a.py": codigo})))


# --- arquivos de teste ---------------------------------------------------------- #
@pytest.mark.parametrize("nome", ["tests/test_db.py", "test_db.py", "db_test.py",
                                  "src/__tests__/a.js", "src/a.spec.ts"])
def test_arquivo_de_teste_vira_aviso(projeto, nome):
    codigo = ('cur.execute(f"SELECT {x}")\n' if nome.endswith(".py")
              else "const papel = 'service_role'\n")
    achados = rodar_custom(projeto({nome: codigo}))
    assert achados and all(f.severity == "LOW" and "arquivo de teste" in f.message
                           for f in achados)


def test_segredo_em_arquivo_de_teste_continua_grave(projeto):
    codigo = "CHAVE = 'AIzaSyA1234567890abcdefghijklmnopqrstuv'\n"  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    (f,) = rodar_custom(projeto({"tests/test_ia.py": codigo}))
    assert f.rule == "SG011" and f.severity == "CRITICAL"


def test_nome_parecido_com_teste_nao_conta():
    assert not sg._eh_arquivo_de_teste("contest.py")
    assert not sg._eh_arquivo_de_teste("latest/app.py")
    assert sg._eh_arquivo_de_teste("app/tests/conftest.py")
