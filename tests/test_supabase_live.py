"""--supabase-live: teste ao vivo do RLS com a chave anon, contra um Supabase falso local."""

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import security_gate as sg


def _jwt(role: str) -> str:
    corpo = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{corpo}.assinatura"


ANON = _jwt("anon")

# O que o "banco" devolve para o visitante (RLS simulado)
TABELAS = {
    "perfis": [{"id": 1, "email": "a@a.com", "nome": "A"}],   # aberta + sensível -> CRITICAL
    "posts": [{"id": 1, "titulo": "oi"}],                      # aberta -> HIGH
    "pedidos": [],                                             # RLS bloqueia -> nada
}
BUCKETS = {"avatars": [{"name": "1.png"}], "privado": []}


class _FakeSupabase(BaseHTTPRequestHandler):
    vistos: list = []
    openapi = True

    def log_message(self, *a):
        pass

    def _responder(self, status, corpo, cab=None):
        dados = json.dumps(corpo).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (cab or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(dados)

    def do_GET(self):
        _FakeSupabase.vistos.append(("GET", self.path, self.headers.get("apikey")))
        if self.headers.get("apikey") != ANON:
            return self._responder(401, {"message": "Invalid API key"})
        if self.path == "/rest/v1/":
            if not _FakeSupabase.openapi:
                return self._responder(401, {"message": "permission denied"})
            return self._responder(200, {"paths": {"/": {}, "/perfis": {}, "/posts": {},
                                                   "/pedidos": {}, "/rpc/fn": {}}})
        if self.path == "/storage/v1/bucket":
            if not _FakeSupabase.openapi:  # sem listagem: o bucket tem que vir do código
                return self._responder(200, [])
            return self._responder(200, [{"id": b, "name": b} for b in BUCKETS])
        if self.path.startswith("/rest/v1/"):
            nome = self.path.split("/rest/v1/")[1].split("?")[0]
            if nome not in TABELAS:
                return self._responder(404, {"code": "42P01"})
            linhas = TABELAS[nome]
            return self._responder(200, linhas, {"Content-Range": f"0-{len(linhas)}/{len(linhas) * 40}"})
        self._responder(404, {})

    def do_POST(self):
        _FakeSupabase.vistos.append(("POST", self.path, self.headers.get("apikey")))
        bucket = self.path.rsplit("/", 1)[-1]
        self._responder(200, BUCKETS.get(bucket, []))


@pytest.fixture
def supabase_falso():
    _FakeSupabase.vistos = []
    _FakeSupabase.openapi = True
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeSupabase)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _ctx(tmp_path, url, chave=ANON, publicos=()):
    return sg.ScanContext(root=str(tmp_path), supabase_url=url, supabase_key=chave,
                          supabase_public=set(publicos))


def test_acha_tabelas_e_bucket_abertos(supabase_falso, tmp_path):
    achados = sg.run_supabase_live(_ctx(tmp_path, supabase_falso))
    resumo = sorted((f.rule, f.severity, f.file) for f in achados)
    assert resumo == [
        ("SG051", "CRITICAL", "(supabase) tabela perfis"),
        ("SG051", "HIGH", "(supabase) tabela posts"),
        ("SG052", "MEDIUM", "(supabase) bucket avatars"),
    ]
    perfis = next(f for f in achados if "perfis" in f.file)
    assert "40 linha(s)" in perfis.message and "email" in perfis.message
    assert "a@a.com" not in perfis.message  # nenhum valor das linhas vai pro relatório


def test_so_leitura(supabase_falso, tmp_path):
    sg.run_supabase_live(_ctx(tmp_path, supabase_falso))
    metodos = {(m, p.split("?")[0].rsplit("/", 1)[0]) for m, p, _ in _FakeSupabase.vistos}
    # o único POST é a listagem de arquivos do Storage (endpoint de leitura)
    assert {p for m, p in metodos if m == "POST"} <= {"/storage/v1/object/list"}


def test_publicas_de_proposito_nao_viram_achado(supabase_falso, tmp_path):
    achados = sg.run_supabase_live(_ctx(tmp_path, supabase_falso, publicos={"posts", "avatars"}))
    assert [f.file for f in achados] == ["(supabase) tabela perfis"]


def test_sem_openapi_usa_nomes_do_codigo_e_do_sql(supabase_falso, projeto):
    _FakeSupabase.openapi = False
    raiz = projeto({
        "app.js": "const { data } = await supabase.from('posts').select('*');\n"
                  "await supabase.storage.from('avatars').upload(p, f);\n",
        "supabase/migrations/001.sql": "create table public.perfis (id int);\n"
                                       "create table auth.outra (id int);\n",
        "x.py": "sb.table('nao_existe').select('*').execute()\n",
    })
    achados = sg.run_supabase_live(_ctx(raiz, supabase_falso))
    assert sorted(f.file for f in achados) == [
        "(supabase) bucket avatars", "(supabase) tabela perfis", "(supabase) tabela posts"]


def test_chave_errada_vira_erro_e_nao_passou(supabase_falso, tmp_path):
    with pytest.raises(sg.ScannerError, match="recusou a chave"):
        sg.run_supabase_live(_ctx(tmp_path, supabase_falso, chave=_jwt("anon") + "x"))


@pytest.mark.parametrize("chave", [_jwt("service_role"), "sb_secret_abc123"])
def test_recusa_chave_secreta(tmp_path, chave):
    with pytest.raises(sg.ScannerError, match="service_role"):
        sg.run_supabase_live(_ctx(tmp_path, "https://x.supabase.co", chave=chave))


def test_exige_https(tmp_path):
    with pytest.raises(sg.ScannerError, match="https"):
        sg.run_supabase_live(_ctx(tmp_path, "http://x.supabase.co"))


def test_sem_url_ou_chave_pula(tmp_path):
    with pytest.raises(sg.ScannerSkip):
        sg.run_supabase_live(_ctx(tmp_path, "", chave=""))


def test_le_url_e_chave_do_env_do_projeto(projeto):
    raiz = projeto({".env.local": "NEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co\n"
                                  f"NEXT_PUBLIC_SUPABASE_ANON_KEY='{ANON}'\n"
                                  "SUPABASE_SERVICE_ROLE_KEY=nao-usar\n"})
    assert sg.supabase_env_do_projeto(str(raiz)) == ("https://abc.supabase.co", ANON)


def test_tipo_da_chave():
    assert sg.supabase_tipo_chave(ANON) == "anon"
    assert sg.supabase_tipo_chave(_jwt("service_role")) == "service_role"
    assert sg.supabase_tipo_chave("sb_publishable_x") == "publishable"
    assert sg.supabase_tipo_chave("sb_secret_x") == "secret"


def test_cli_reprova_com_tabela_aberta(supabase_falso, cli, tmp_path):
    r = cli(tmp_path, "--only", "custom", "--supabase-live", "--supabase-url", supabase_falso,
            "--supabase-key", ANON, "--no-config")
    assert r.returncode == 1, r.stdout
    assert "SG051" in r.stdout and "perfis" in r.stdout


def test_sem_a_opcao_nao_acessa_a_rede(supabase_falso, cli, projeto):
    raiz = projeto({".env": f"SUPABASE_URL={supabase_falso}\nSUPABASE_ANON_KEY={ANON}\n"})
    r = cli(raiz, "--only", "custom", "--no-config")
    assert "supabase-live" not in r.stdout and _FakeSupabase.vistos == []
