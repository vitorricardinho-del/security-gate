"""Agrupamento: o mesmo problema apontado por vários scanners vira um item só."""

import json

import security_gate as sg

F = sg.Finding


def _sql(tool, rule, sev="HIGH", line=15, fix=""):
    return F(tool, sev, f"possible SQL injection ({rule})", "app.py", line, rule, fix)


def test_junta_mesmo_problema_de_scanners_diferentes():
    custom = _sql("custom", "SG004", fix="use parâmetros")
    bandit = _sql("bandit", "B608", "MEDIUM")
    semgrep = _sql("semgrep", "python.lang.formatted-sql-query", "MEDIUM")
    (item,) = sg.group_findings([bandit, semgrep, custom])
    assert item is custom and item.severity == "HIGH"
    assert {o.tool for o in item.also} == {"bandit", "semgrep"}
    assert sg.also_text(item) == "bandit B608, semgrep formatted-sql-query"


def test_principal_e_o_mais_grave():
    fraco = _sql("custom", "SG004", "MEDIUM", fix="dica")
    forte = _sql("semgrep", "tainted-sql", "CRITICAL")
    (item,) = sg.group_findings([fraco, forte])
    assert item is forte and item.fix == "dica"  # herda a dica do outro


def test_nao_junta_linhas_categorias_ou_mesmo_scanner_diferentes():
    achados = [
        _sql("custom", "SG004", line=15), _sql("bandit", "B608", line=16),   # linhas diferentes
        F("bandit", "MEDIUM", "Call to requests without timeout", "app.py", 37, "B113"),
        F("custom", "MEDIUM", "verify=False", "app.py", 37, "SG009"),        # categorias diferentes
        _sql("semgrep", "a.sql", line=20), _sql("semgrep", "b.sql", line=20),  # mesmo scanner
        F("pip-audit", "HIGH", "flask: SQL", "requirements.txt", 0, "PYSEC-1"),  # sem linha
    ]
    assert len(sg.group_findings(achados)) == len(achados)


def test_flatten_desfaz_o_agrupamento():
    achados = [_sql("custom", "SG004"), _sql("bandit", "B608"), _sql("semgrep", "x.sql")]
    agrupados = sg.group_findings(list(achados))
    assert len(agrupados) == 1
    assert sorted(f.tool for f in sg.flatten_findings(agrupados)) == ["bandit", "custom", "semgrep"]


def _gate_com_scanner_falso(raiz, **kw):
    sg.SCANNERS["falso"] = (None, lambda ctx: [_sql("falso", "B608", "MEDIUM", line=1)])
    return sg.run_gate(sg.ScanContext(root=str(raiz)), sg.DEFAULT_FAIL_ON,
                       ["custom", "falso"], **kw)


def test_run_gate_agrupa_e_sarif_mantem_todos(projeto):
    raiz = projeto({"app.py": 'cur.execute(f"SELECT * FROM u WHERE id = {i}")\n'})
    r = _gate_com_scanner_falso(raiz)
    assert len(r.findings) == 1 and r.findings[0].tool == "custom"
    assert not r.passed
    sarif = sg.to_sarif(r)
    assert sum(len(run["results"]) for run in sarif["runs"]) == 2
    json.dumps(sg.to_dict(r))  # JSON continua serializável com os agrupados
    assert "também" in sg.to_markdown(r) and "também apontado por" in sg.to_ai_prompt(r)
    assert "também apontado por" in sg.to_html(r)


def test_run_gate_sem_agrupar(projeto):
    raiz = projeto({"app.py": 'cur.execute(f"SELECT * FROM u WHERE id = {i}")\n'})
    assert len(_gate_com_scanner_falso(raiz, group=False).findings) == 2


def test_baseline_sem_agrupar_continua_valendo_com_agrupamento(projeto):
    """O baseline guarda um item por scanner; com agrupamento nada vira 'novo'."""
    raiz = projeto({"app.py": 'cur.execute(f"SELECT * FROM u WHERE id = {i}")\n'})
    antes = _gate_com_scanner_falso(raiz, group=False)
    destino = raiz / sg.BASELINE_NAME
    sg.save_baseline(str(destino), antes.findings, sg.LineCache(str(raiz)))
    depois = _gate_com_scanner_falso(raiz, baseline=sg.load_baseline(str(destino)))
    assert depois.passed and depois.baseline_count == 2 and not depois.findings


def test_cli_no_group(projeto, cli):
    raiz = projeto({"app.py": "x = 1\n"})
    r = cli(raiz, "--only", "custom", "--no-group", "--no-config")
    assert r.returncode == 0, r.stdout + r.stderr


def test_host_0000_bandit_e_semgrep_viram_um():
    b = sg.Finding("bandit", "MEDIUM", "Possible binding to all interfaces.", "app.py", 9, "B104")
    s = sg.Finding("semgrep", "MEDIUM", "Running flask app with host 0.0.0.0 could expose the "
                   "server publicly.", "app.py", 9,
                   "python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host")
    assert len(sg.group_findings([b, s])) == 1
