"""Resultado INCOMPLETO, reservas do pip-audit/osv-scanner e semgrep sem telemetria."""

import json
import subprocess

import pytest

import security_gate as sg


def _quebra(ctx):
    raise sg.ScannerError("quebrou")


def _gate(tmp_path, scanners, strict=False):
    sg.SCANNERS.update({n: (None, f) for n, f in scanners.items()})
    return sg.run_gate(sg.ScanContext(root=str(tmp_path)), sg.DEFAULT_FAIL_ON, list(scanners),
                       strict=strict)


def _saidas(r, capsys):
    sg.print_report(r, sg.DEFAULT_FAIL_ON)
    return {"terminal": capsys.readouterr().out, "md": sg.to_markdown(r),
            "html": sg.to_html(r), "ia": sg.to_ai_prompt(r)}


# --- o texto não pode parecer aprovado -------------------------------------- #
@pytest.mark.parametrize("scanners", [
    {"_quebra": _quebra},                                  # nenhum rodou
    {"_quebra": _quebra, "_ok": lambda ctx: []},           # um rodou, outro não
])
@pytest.mark.parametrize("quiet", [True, False])
def test_scanner_com_erro_vira_incompleto(tmp_path, capsys, scanners, quiet):
    sg._QUIET = quiet
    r = _gate(tmp_path, scanners)
    capsys.readouterr()
    assert r.passed and r.incompleto()  # não é REPROVOU: quem decide o código é o main
    for nome, texto in _saidas(r, capsys).items():
        assert "INCOMPLETO" in texto and "PASSOU" not in texto, nome
        assert "✔" not in texto, nome
    assert sg.to_dict(r)["incompleto"] is True


def test_nenhum_scanner_terminou_diz_que_nada_foi_conferido(tmp_path, capsys):
    saidas = _saidas(_gate(tmp_path, {"_quebra": _quebra}), capsys)
    assert all("nada foi conferido" in t for t in saidas.values())
    assert "Nenhum achado" not in saidas["md"] + saidas["html"]


def test_scanner_pulado_sem_nenhum_rodar_nao_parece_aprovado(cli, projeto):
    r = cli(projeto({"a.txt": "x"}), "--only", "pip-audit", "--no-config")
    assert r.returncode == 3 and "PASSOU" not in r.stdout and "INCOMPLETO" in r.stdout


@pytest.mark.parametrize("scanners, extra, codigo", [
    ({"_quebra": _quebra}, [], 3),                                  # nada foi conferido
    ({"_quebra": _quebra}, ["--strict"], 1),                        # estrito continua REPROVOU
    ({"_quebra": _quebra, "_ok": lambda ctx: []}, [], 0),           # falha parcial não mudou
    ({"_quebra": _quebra, "_ok": lambda ctx: []}, ["--strict"], 1),
    ({"_ok": lambda ctx: []}, [], 0),
])
def test_codigo_de_saida(monkeypatch, tmp_path, capsys, scanners, extra, codigo):
    sg.SCANNERS.update({n: (None, f) for n, f in scanners.items()})
    monkeypatch.setattr("sys.argv", ["security-gate", str(tmp_path), "--no-config", *extra,
                                     "--only", *scanners])
    assert sg.main() == codigo
    saida = capsys.readouterr().out
    assert ("Nenhum scanner terminou" in saida) is (codigo == 3)
    # a dica do --strict só ajuda quando o gate ainda sai com 0
    assert ("Use --strict" in saida) is (codigo == 0 and "_quebra" in scanners)


def test_tudo_certo_continua_passou(tmp_path, capsys):
    r = _gate(tmp_path, {"_ok": lambda ctx: []})
    assert not r.incompleto() and sg.to_dict(r)["incompleto"] is False
    assert "✔ PASSOU" in _saidas(r, capsys)["terminal"]


def test_achado_grave_reprova_mesmo_com_scanner_quebrado(tmp_path, capsys):
    r = _gate(tmp_path, {"_quebra": _quebra, "_ok": lambda ctx: [sg.Finding("_ok", "HIGH", "x")]})
    assert not r.passed and not r.incompleto()
    assert "REPROVOU" in _saidas(r, capsys)["terminal"]


def test_incompleto_em_ingles(tmp_path, capsys):
    sg.set_lang("en")
    try:
        saidas = _saidas(_gate(tmp_path, {"_quebra": _quebra}), capsys)
    finally:
        sg.set_lang("pt")
    assert all("INCOMPLETE" in t and "nothing was checked" in t for t in saidas.values())


def test_scanner_parcial_mostra_achados_e_estrito_reprova(tmp_path):
    def parcial(ctx):
        raise sg.ScannerParcial("faltou x", [sg.Finding("_p", "LOW", "aviso")])

    r = _gate(tmp_path, {"_p": parcial})
    assert r.ran == ["_p"] and len(r.findings) == 1 and r.incompleto()
    assert r.failed == ["_p (parcial: faltou x)"]
    assert not _gate(tmp_path, {"_p": parcial}, strict=True).passed


# --- semgrep com a telemetria desligada ------------------------------------- #
@pytest.mark.parametrize("valor, pacotes", [
    ("off", True), ("OFF", True), ("false", True), ("0", True), ("on", False), ("auto", False), ("", False)])
def test_semgrep_sem_telemetria_usa_pacotes_fixos(monkeypatch, tmp_path, valor, pacotes):
    cmds = []

    def _run(cmd, timeout=None):
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"results": []}', stderr="")

    monkeypatch.setenv("SEMGREP_SEND_METRICS", valor)
    monkeypatch.setattr(sg, "_run", _run)
    sg.run_semgrep(sg.ScanContext(root=str(tmp_path)))
    (cmd,) = cmds
    assert ("auto" in cmd) is not pacotes
    assert all(p in cmd for p in sg.SEMGREP_PACOTES) is pacotes
    assert (cmd[cmd.index("--metrics") + 1] == "off") if pacotes else "--metrics" not in cmd
    assert any("sg_taint_" in x for x in cmd)  # as regras do gate entram nos dois casos


# --- pip-audit: versões que não combinam ------------------------------------ #
REQ = ("# app\nsupabase==2.3.0\ngoogle-genai>=1.30.0\nFlask[async]==2.0.0 ; python_version > '3'\n"
       "-r extra.txt\n--index-url https://user:segredo@pypi.exemplo/simple\n"
       "minha @ git+https://token123@git.exemplo/x.git\ngit+https://token456@git.exemplo/y.git\n")
CONFLITO = "ERROR: Cannot install because these package versions have conflicting dependencies."
RESPOSTA = {"dependencies": [
    {"name": "supabase", "version": "2.3.0", "vulns": []},
    {"name": "flask", "version": "2.0.0", "vulns": [{"id": "PYSEC-2023-62", "fix_versions": ["2.2.5"]}]},
    {"name": "interna", "skip_reason": "não está no PyPI"}]}


def _pip_audit(monkeypatch, tmp_path, primeira, reserva=RESPOSTA, req=REQ):
    (tmp_path / "requirements.txt").write_text(req, encoding="utf-8")
    (tmp_path / "extra.txt").write_text("interna==1.0\n-r requirements.txt\n", encoding="utf-8")
    vistos = {}

    def _run(cmd, timeout=None):
        if "--no-deps" not in cmd:
            vistos["limite"] = timeout
            if primeira == "timeout":
                raise subprocess.TimeoutExpired(cmd, timeout)
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=primeira)
        vistos["reserva"] = timeout
        with open(cmd[cmd.index("-r") + 1], encoding="utf-8") as fh:
            vistos["lista"] = fh.read().split()
        if reserva is None:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(reserva), stderr="")

    monkeypatch.setattr(sg, "_run", _run)
    with pytest.raises((sg.ScannerParcial, sg.ScannerError)) as e:
        sg.run_pip_audit(sg.ScanContext(root=str(tmp_path), timeout=100))
    return e.value, vistos


@pytest.mark.parametrize("primeira, motivo", [
    (CONFLITO, "não instalam juntas"), ("timeout", "a tempo (75s)")])
def test_pip_audit_reserva_confere_as_versoes_fixas(monkeypatch, tmp_path, primeira, motivo):
    erro, vistos = _pip_audit(monkeypatch, tmp_path, primeira)
    assert isinstance(erro, sg.ScannerParcial) and motivo in str(erro)
    assert vistos["lista"] == ["supabase==2.3.0", "Flask==2.0.0", "interna==1.0"]
    assert vistos["limite"] + vistos["reserva"] == 100  # não passa do limite do usuário
    (achado,) = erro.achados
    assert (achado.package, achado.file, achado.line) == ("flask", "requirements.txt", 4)
    # diz o que ficou sem conferir, sem vazar senha de link
    assert "só as 2 com versão exata" in str(erro)
    assert all(x in str(erro) for x in ("interna==1.0", "google-genai", "minha"))
    assert "token" not in str(erro) and "segredo" not in str(erro)


def test_pip_audit_reserva_tambem_falha(monkeypatch, tmp_path):
    erro, _ = _pip_audit(monkeypatch, tmp_path, "timeout", reserva=None)
    assert isinstance(erro, sg.ScannerError) and "também falhou" in str(erro)


def test_pip_audit_sem_versao_fixa(monkeypatch, tmp_path):
    erro, vistos = _pip_audit(monkeypatch, tmp_path, CONFLITO, req="flask>=2\nx==1.*\n")
    assert isinstance(erro, sg.ScannerError) and "versão exata" in str(erro)
    assert "lista" not in vistos


def test_pip_audit_outro_erro_nao_usa_a_reserva(monkeypatch, tmp_path):
    erro, vistos = _pip_audit(monkeypatch, tmp_path, "ERROR: sem rede")
    assert isinstance(erro, sg.ScannerError) and "sem rede" in str(erro) and "lista" not in vistos


# --- osv-scanner: a busca das indiretas não termina -------------------------- #
def test_osv_reserva_sem_resolver(monkeypatch, tmp_path):
    cmds = []

    def _run(cmd, timeout=None):
        cmds.append((cmd, timeout))
        if "--no-resolve" not in cmd:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"results": []}', stderr="")

    monkeypatch.setattr(sg, "_run", _run)
    with pytest.raises(sg.ScannerParcial, match="indiretas ficaram sem conferir"):
        sg.run_osv(sg.ScanContext(root=str(tmp_path), timeout=100))
    assert [t for _, t in cmds] == [75, 25]


def test_osv_reserva_que_falha_e_erro(monkeypatch, tmp_path):
    def _run(cmd, timeout=None):
        if "--no-resolve" not in cmd:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr="flag desconhecida")

    monkeypatch.setattr(sg, "_run", _run)
    with pytest.raises(sg.ScannerError, match="a tempo"):
        sg.run_osv(sg.ScanContext(root=str(tmp_path)))
