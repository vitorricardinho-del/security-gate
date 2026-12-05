"""Política, duplicados, exceções e comentários '# gate: ignore'."""

import pytest

import security_gate as sg

F = sg.Finding


def test_politica_padrao():
    assert sg.apply_policy([F("x", "MEDIUM", "m"), F("x", "LOW", "l")], sg.DEFAULT_FAIL_ON)
    assert not sg.apply_policy([F("x", "HIGH", "h")], sg.DEFAULT_FAIL_ON)
    assert not sg.apply_policy([F("x", "CRITICAL", "c")], sg.DEFAULT_FAIL_ON)
    assert sg.apply_policy([], sg.DEFAULT_FAIL_ON)


def test_politica_rigida_e_minusculas():
    assert not sg.apply_policy([F("x", "MEDIUM", "m")], ["medium", "high"])


def test_dedupe_mantem_ordem_e_remove_repetidos():
    a, b = F("t", "HIGH", "m", "a.py", 1), F("t", "HIGH", "m", "b.py", 1)
    assert sg.dedupe([a, b, a]) == [a, b]


@pytest.mark.parametrize(("ignore", "removidos"), [
    (["B101"], 2),
    (["B101:app.py"], 1),
    (["B101:app.py:10"], 1),
    (["B101:app.py:11"], 0),
    (["B101:outro.py"], 0),
    (["XYZ"], 0),
    ([], 0),
])
def test_lista_de_excecoes(ignore, removidos):
    achados = [F("bandit", "LOW", "a", "src/app.py", 10, "B101"),
               F("bandit", "LOW", "a", "views.py", 3, "B101")]
    _, n = sg.apply_ignore(achados, ignore)
    assert n == removidos


@pytest.mark.parametrize(("linha", "esperado"), [
    ("x = 1", None),
    ("x = 1  # gate: ignore", set()),
    ("x = 1  # gate: ignore SG001", {"SG001"}),
    ("x = 1  # gate: ignore SG001, B105 (motivo)", {"SG001", "B105"}),
    ("x = 1  # gate: ignore SG001 -- servidor local", {"SG001"}),
    ("// GATE: IGNORE SG011", {"SG011"}),
    ("<!-- gate: ignore SG010 -->", {"SG010"}),
])
def test_parse_comentario_inline(linha, esperado):
    assert sg._parse_inline(linha) == esperado


def test_ignore_inline_linha_e_linha_de_cima(projeto):
    raiz = projeto({"app.py": (
        "a = 1  # gate: ignore SG002\n"       # 1: ignora SG002 nesta linha
        "# gate: ignore SG001 (local)\n"      # 2: comentário que vale para a 3
        "app.run(debug=True)\n"               # 3
        "b = 2  # gate: ignore SG999\n"       # 4: regra errada -> não ignora
        "c = 3\n"                             # 5: linha de cima não é só comentário
    )})
    achados = [F("custom", "HIGH", "m", "app.py", 1, "SG002"),
               F("custom", "HIGH", "m", "app.py", 3, "SG001"),
               F("custom", "HIGH", "m", "app.py", 4, "SG002"),
               F("custom", "HIGH", "m", "app.py", 5, "SG002")]
    mantidos, n = sg.apply_inline_ignores(achados, sg.LineCache(str(raiz)))
    assert n == 2
    assert [f.line for f in mantidos] == [4, 5]


def test_normaliza_caminhos_das_ferramentas(tmp_path, monkeypatch):
    (tmp_path / "proj" / "src").mkdir(parents=True)
    (tmp_path / "proj" / "src" / "a.py").write_text("x", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    raiz = (tmp_path / "proj").resolve()
    assert sg._normalize_file("proj/src/a.py", raiz, tmp_path) == "src/a.py"       # relativo ao terminal
    assert sg._normalize_file("src/a.py", raiz, tmp_path) == "src/a.py"            # relativo à raiz
    assert sg._normalize_file(str(raiz / "src" / "a.py"), raiz, tmp_path) == "src/a.py"  # absoluto
    assert sg._normalize_file("(ambiente)", raiz, tmp_path) == "(ambiente)"
