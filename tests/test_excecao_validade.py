"""Exceções com validade: until=AAAA-MM-DD e owner=nome no 'gate: ignore' e na lista ignore."""

import json
from datetime import date

import pytest

import security_gate as sg

F = sg.Finding
HOJE = date(2027, 1, 10)


@pytest.fixture(autouse=True)
def hoje_fixo(monkeypatch):
    monkeypatch.setattr(sg, "_hoje", lambda: HOJE)


@pytest.mark.parametrize(("ate", "estado"), [
    (None, ""),
    ("", ""),
    ("2027-06-01", "ok"),
    ("2027-02-09", "vencendo"),   # 30 dias: ainda avisa
    ("2027-01-10", "vencendo"),   # vence hoje: ainda vale
    ("2027-01-09", "vencida"),
    ("10/01/2027", "invalida"),
    ("amanhã", "invalida"),
    (date(2026, 12, 31), "vencida"),  # TOML sem aspas vira date
])
def test_estado_da_validade(ate, estado):
    assert sg._estado_validade(ate)[0] == estado


@pytest.mark.parametrize(("linha", "regras", "opcoes"), [
    ("x  # gate: ignore SG001 until=2027-03-01", {"SG001"}, {"until": "2027-03-01"}),
    ("x  # gate: ignore SG001, B105 until=2027-03-01 owner=vitor (motivo)",
     {"SG001", "B105"}, {"until": "2027-03-01", "owner": "vitor"}),
    ("x  # gate: ignore expires=2027-03-01 -- tudo", set(), {"until": "2027-03-01"}),
    ("// gate: ignore SG011 OWNER=time-api", {"SG011"}, {"owner": "time-api"}),
])
def test_parse_opcoes_no_comentario(linha, regras, opcoes):
    assert sg._parse_inline_completo(linha) == (regras, opcoes)
    assert sg._parse_inline(linha) == regras  # quem usa só as regras não vê as opções


def _inline(projeto, linha_comentario):
    raiz = projeto({"app.py": f"{linha_comentario}\napp.run(debug=True)\n"})
    achado = F("custom", "HIGH", "debug ligado", "app.py", 2, "SG001")
    avisos = []
    mantidos, n = sg.apply_inline_ignores([achado], sg.LineCache(str(raiz)), avisos)
    return mantidos, n, avisos


def test_inline_no_prazo_ignora_sem_aviso(projeto):
    mantidos, n, avisos = _inline(projeto, "# gate: ignore SG001 until=2027-12-31 (local)")
    assert (mantidos, n, avisos) == ([], 1, [])


def test_inline_vencendo_ignora_e_avisa(projeto):
    mantidos, n, avisos = _inline(projeto, "# gate: ignore SG001 until=2027-01-20 owner=vitor")
    assert (mantidos, n) == ([], 1)
    assert avisos == [{"estado": "vencendo", "onde": "app.py:1", "regras": "SG001",
                       "ate": "2027-01-20", "responsavel": "vitor"}]


def test_inline_vencida_volta_a_contar(projeto):
    mantidos, n, avisos = _inline(projeto, "# gate: ignore SG001 until=2027-01-01 owner=vitor")
    assert n == 0 and len(mantidos) == 1
    assert "[exceção vencida em 2027-01-01]" in mantidos[0].message
    assert avisos[0]["estado"] == "vencida"


def test_inline_data_invalida_nao_vale(projeto):
    mantidos, n, avisos = _inline(projeto, "# gate: ignore SG001 until=31/12/2027")
    assert n == 0 and len(mantidos) == 1
    assert "[exceção com data inválida: 31/12/2027]" in mantidos[0].message
    assert avisos[0]["estado"] == "invalida"


def test_inline_sem_validade_continua_igual(projeto):
    mantidos, n, avisos = _inline(projeto, "# gate: ignore SG001 (servidor local)")
    assert (mantidos, n, avisos) == ([], 1, [])


@pytest.mark.parametrize(("item", "removidos", "estado"), [
    ("SG001:app.py", 1, None),
    ("SG001:app.py until=2027-12-31", 1, None),
    ("SG001:app.py until=2027-01-15 owner=vitor", 1, "vencendo"),
    ("SG001:app.py until=2026-12-01", 0, "vencida"),
    ({"rule": "SG001:app.py", "until": date(2027, 12, 31), "owner": "x", "reason": "r"}, 1, None),
    ({"rule": "SG001:app.py", "until": "2026-12-01"}, 0, "vencida"),
    ({"rule": "SG001:app.py", "expires": "2027-01-11"}, 1, "vencendo"),
    ({"rule": "SG001:app.py", "until": "logo"}, 0, "invalida"),
])
def test_lista_ignore_com_validade(item, removidos, estado):
    achado = F("custom", "HIGH", "m", "src/app.py", 3, "SG001")
    avisos = []
    _, n = sg.apply_ignore([achado], [item], avisos)
    assert n == removidos
    assert [a["estado"] for a in avisos] == ([estado] if estado else [])


def test_lista_ignore_basta_uma_excecao_no_prazo():
    achado = F("custom", "HIGH", "m", "app.py", 3, "SG001")
    _, n = sg.apply_ignore([achado], ["SG001 until=2026-01-01", "SG001:app.py until=2028-01-01"])
    assert n == 1


def test_gate_reprova_com_excecao_vencida_e_relata(projeto):
    raiz = projeto({
        "app.py": "# gate: ignore SG001 until=2026-12-31 owner=vitor (só local)\n"
                  "app.run(debug=True)\n",
        "config.py": "SECRET_KEY = 'uma-chave-fixa-bem-grande'\n",
    })
    ctx = sg.ScanContext(root=str(raiz))
    ignore = [{"rule": "SG002:config.py", "until": "2027-01-31", "owner": "ana"}]
    r = sg.run_gate(ctx, sg.DEFAULT_FAIL_ON, ["custom"], ignore=ignore)
    assert not r.passed
    assert {f.rule for f in r.findings if f.severity == "HIGH"} == {"SG001"}
    assert sorted(a["estado"] for a in r.excecoes_avisos) == ["vencendo", "vencida"]

    md = sg.to_markdown(r)
    assert "Exceções vencidas (os achados voltaram a contar):** 1" in md
    assert "app.py:1 [SG001] venceu em 2026-12-31 — responsável: vitor" in md
    assert "Exceções que vencem em até 30 dias:** 1" in md
    assert json.loads(json.dumps(sg.to_dict(r)))["excecoes_com_validade"] == r.excecoes_avisos
    assert "Exceções vencidas" in sg.to_html(r)


def test_arquivos_com_bom_do_windows(tmp_path):
    # O PowerShell 5 e o Bloco de Notas antigo gravam UTF-8 com BOM
    (tmp_path / "app.py").write_bytes(
        "# gate: ignore SG001 until=2026-01-01 owner=vitor\napp.run(debug=True)\n".encode("utf-8-sig"))
    (tmp_path / "security_gate.toml").write_bytes(
        '[gate]\nignore = [{ rule = "SG002", until = 2027-12-31 }]\n'.encode("utf-8-sig"))
    cfg, _ = sg.load_config(str(tmp_path), None)
    assert cfg["gate"]["ignore"] == [{"rule": "SG002", "until": date(2027, 12, 31)}]
    r = sg.run_gate(sg.ScanContext(root=str(tmp_path)), sg.DEFAULT_FAIL_ON, ["custom"])
    assert [a["estado"] for a in r.excecoes_avisos] == ["vencida"]


def test_relatorio_em_ingles(projeto):
    raiz = projeto({"app.py": "app.run(debug=True)  # gate: ignore SG001 until=2026-01-01\n"})
    sg.set_lang("en")
    try:
        r = sg.run_gate(sg.ScanContext(root=str(raiz)), sg.DEFAULT_FAIL_ON, ["custom"])
        assert "[exception expired on 2026-01-01]" in r.findings[0].message
        assert "Expired exceptions (their findings count again):** 1" in sg.to_markdown(r)
    finally:
        sg.set_lang("pt")
