"""Regras de SQL do Supabase (SG023–SG027): RLS, policies, funções e GRANT."""

import pytest
from conftest import regras, rodar_custom

import security_gate as sg


# projeto do Supabase (sem isso, "tabela sem RLS" não se aplica: veja os testes no fim)
SUPABASE = {"supabase/config.toml": 'project_id = "x"\n'}


def _sql(projeto, texto, nome="schema.sql", extra=None):
    arquivos = {nome: texto, **SUPABASE, **(extra or {})}
    return rodar_custom(projeto(arquivos))


# --- SG023: tabela sem RLS -------------------------------------------------- #
def test_tabela_sem_rls(projeto):
    (a,) = _sql(projeto, "-- tabela\ncreate table if not exists public.notas (\n  id int\n);\n")
    assert a.rule == "SG023" and a.line == 2 and a.severity == "HIGH" and "'notas'" in a.message


@pytest.mark.parametrize("enable", [
    "alter table notas enable row level security;",
    "ALTER TABLE public.notas ENABLE ROW LEVEL SECURITY;",
    'alter table if exists only "notas"\n  enable row level security;',
])
def test_tabela_com_rls_nao_acusa(projeto, enable):
    assert _sql(projeto, f"create table notas (id int);\n{enable}\n") == []


def test_rls_ligado_em_outra_migracao(projeto):
    achados = _sql(projeto, "create table notas (id int);\n", nome="m/001.sql",
                   extra={"m/002.sql": "alter table notas enable row level security;\n"})
    assert achados == []


def test_rls_em_outra_migracao_no_modo_changed(projeto):
    raiz = projeto({"m/001.sql": "create table notas (id int);\n",
                    "m/002.sql": "alter table notas enable row level security;\n"})
    ctx = sg.ScanContext(root=str(raiz), changed=["m/001.sql"])
    assert sg.run_custom(ctx) == []


def test_tabela_de_outro_schema_e_temporaria_nao_acusam(projeto):
    texto = ("create table private.segredos (id int);\n"
             "create temp table t (id int);\n"
             "create table auth.x (id int);\n")
    assert _sql(projeto, texto) == []


def test_mesma_tabela_duas_vezes_no_arquivo_acusa_uma(projeto):
    texto = "create table a (id int);\ncreate table if not exists a (id int);\n"
    assert len(_sql(projeto, texto)) == 1


def test_ponto_e_virgula_dentro_de_texto_e_comentario(projeto):
    texto = ("create table a (\n  nome text default 'x;y', -- isso; não fecha\n  id int\n);\n"
             "/* create table falsa (id int); */\n"
             "alter table a enable row level security;\n")
    assert _sql(projeto, texto) == []


def test_gate_ignore_em_sql(projeto):
    texto = "-- gate: ignore SG023 (RLS ligado pelo painel)\ncreate table a (id int);\n"
    raiz = projeto({"s.sql": texto, **SUPABASE})
    r = sg.run_gate(sg.ScanContext(root=str(raiz)), ["HIGH"], ["custom"])
    assert r.findings == [] and r.inline_ignored == 1


# --- SG024: RLS desligado --------------------------------------------------- #
def test_rls_desligado(projeto):
    achados = _sql(projeto, "create table a (id int);\nalter table a enable row level security;\n"
                            "alter table a disable row level security;\n")
    assert regras(achados) == {"SG024"} and achados[0].line == 3


# --- SG025: policy aberta --------------------------------------------------- #
BASE = "create table t (id int);\nalter table t enable row level security;\n"


@pytest.mark.parametrize("policy, sev", [
    ('create policy "todos" on t for insert to anon with check (true);', "HIGH"),
    ("create policy p on public.t using (true);", "HIGH"),               # sem FOR = all, sem TO = public
    ('create policy "ler" on t for select using (true);', "MEDIUM"),     # leitura pública
    ("create policy p on t for update to authenticated\n  using (true);", "MEDIUM"),
])
def test_policy_aberta(projeto, policy, sev):
    (a,) = _sql(projeto, BASE + policy + "\n")
    assert a.rule == "SG025" and a.severity == sev


@pytest.mark.parametrize("policy", [
    "create policy p on t for select to authenticated using (true);",  # comum e intencional
    "create policy p on t for all to authenticated using (auth.uid() = user_id);",
    "create policy p on t for insert with check (auth.uid() = dono);",
])
def test_policy_restrita_nao_acusa(projeto, policy):
    assert _sql(projeto, BASE + policy + "\n") == []


# --- SG026: SECURITY DEFINER ------------------------------------------------ #
def test_security_definer_sem_search_path(projeto):
    texto = ("create or replace function public.apaga()\nreturns void\nlanguage plpgsql\n"
             "security definer\nas $$\nbegin\n  delete from t; -- ; no corpo\nend;\n$$;\n")
    (a,) = _sql(projeto, texto)
    assert a.rule == "SG026" and a.line == 1


@pytest.mark.parametrize("texto", [
    "create function f() returns int language sql security definer set search_path = '' "
    "as $$ select 1 $$;",
    "create function f() returns int as $body$ select 1 $body$ language sql security definer "
    "set search_path = public;",
    "create function f() returns int as $$ select 'security definer' $$ language sql;",
])
def test_security_definer_ok(projeto, texto):
    assert _sql(projeto, texto + "\n") == []


# --- SG027: GRANT ----------------------------------------------------------- #
@pytest.mark.parametrize("texto, acusa", [
    ("grant all on table t to anon;", True),
    ("grant insert, update on public.t to anon, authenticated;", True),
    ("grant delete on all tables in schema public to public;", True),
    ("grant select on t to anon;", False),
    ("grant all on t to service_role;", False),
])
def test_grant(projeto, texto, acusa):
    assert (regras(_sql(projeto, texto + "\n")) == {"SG027"}) is acusa


# --- geral ------------------------------------------------------------------- #
def test_regras_sql_podem_ser_desligadas(projeto):
    sg._CUSTOM_DISABLED.update({"SG023", "SG025"})
    assert _sql(projeto, "create table a (id int);\ncreate policy p on a using (true);\n") == []


def test_chave_de_api_em_sql_tambem_e_acusada(projeto):
    texto = "insert into cfg values ('AIzaSyA1234567890abcdefghijklmnopqrstuv');\n"  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    assert regras(_sql(projeto, texto)) == {"SG011"}


def test_comandos_sql_e_linhas():
    cmds = sg._sql_statements("\n\nselect 1;\n-- x\nselect\n 2;select 3")
    assert [linha for linha, _ in cmds] == [3, 5, 6]


def test_list_rules_mostra_regras_sql(capsys):
    sg.list_rules()
    saida = capsys.readouterr().out
    assert all(r in saida for r in ("SG023", "SG024", "SG025", "SG026", "SG027"))


# --- só em projeto do Supabase ------------------------------------------------ #
def test_sql_sem_supabase_nao_acusa_tabela_sem_rls(projeto):
    # SQLite do tutorial do Flask, migração do Prisma: ninguém chega com a chave anon
    raiz = projeto({"flaskr/schema.sql": "CREATE TABLE user (id INTEGER PRIMARY KEY);\n",
                    "app.py": "import sqlite3\n"})
    assert rodar_custom(raiz) == []


@pytest.mark.parametrize("sinal", [
    {"package.json": '{"dependencies": {"@supabase/supabase-js": "^2.0.0"}}'},
    {"requirements.txt": "supabase==2.4.0\n"},
    {".env": "SUPABASE_URL=https://abc.supabase.co\n"},
    {"supabase/migrations/README.md": "migrações\n"},
    {"outra.sql": "create policy p on x for select to authenticated using (true);\n"},
])
def test_sinais_de_projeto_supabase(projeto, sinal):
    raiz = projeto({"schema.sql": "create table notas (id int);\n", **sinal})
    assert "SG023" in regras(rodar_custom(raiz))


def test_sinal_de_supabase_fora_dos_arquivos_mudados(projeto):
    raiz = projeto({"m/001.sql": "create table notas (id int);\n",
                    "requirements.txt": "supabase\n"})
    ctx = sg.ScanContext(root=str(raiz), changed=["m/001.sql"])
    assert regras(sg.run_custom(ctx)) == {"SG023"}
