"""Baseline: problemas antigos não reprovam; só os novos."""

import security_gate as sg


def _gate(raiz, baseline=None):
    return sg.run_gate(sg.ScanContext(root=str(raiz)), sg.DEFAULT_FAIL_ON, ["custom"],
                       baseline=baseline)


def _criar_baseline(raiz):
    antes = _gate(raiz)
    destino = raiz / sg.BASELINE_NAME
    sg.save_baseline(str(destino), antes.findings, sg.LineCache(str(raiz)))
    return sg.load_baseline(str(destino)), antes


def test_baseline_ida_e_volta(projeto):
    raiz = projeto({".gitignore": ".env\n", "app.py": "app.secret_key = 'abc12345'\n"})
    base, antes = _criar_baseline(raiz)
    assert sum(base.values()) == len(antes.findings) == 1
    assert _gate(raiz, base).passed


def test_linha_que_muda_de_lugar_continua_reconhecida(projeto):
    raiz = projeto({".gitignore": ".env\n", "app.py": "app.secret_key = 'abc12345'\n"})
    base, _ = _criar_baseline(raiz)
    (raiz / "app.py").write_text("import os\nimport sys\n\napp.secret_key = 'abc12345'\n",
                                 encoding="utf-8")
    r = _gate(raiz, base)
    assert r.passed and r.baseline_count == 1 and not r.findings


def test_problema_novo_reprova(projeto):
    raiz = projeto({".gitignore": ".env\n", "app.py": "app.secret_key = 'abc12345'\n"})
    base, _ = _criar_baseline(raiz)
    (raiz / "novo.py").write_text("app.run(debug=True)\n", encoding="utf-8")
    r = _gate(raiz, base)
    assert not r.passed and [f.rule for f in r.findings] == ["SG001"]


def test_mesmo_erro_repetido_conta_como_novo(projeto):
    """Se havia 1 SECRET_KEY fixa e agora há 2 iguais, a segunda é nova."""
    raiz = projeto({".gitignore": ".env\n", "app.py": "app.secret_key = 'abc12345'\n"})
    base, _ = _criar_baseline(raiz)
    (raiz / "outro.py").write_text("app.secret_key = 'abc12345'\n", encoding="utf-8")
    r = _gate(raiz, base)
    assert r.baseline_count == 1 and len(r.findings) == 1


def test_avisa_problemas_corrigidos(projeto):
    raiz = projeto({".gitignore": ".env\n",
                    "app.py": "app.secret_key = 'abc12345'\napp.run(debug=True)\n"})
    base, _ = _criar_baseline(raiz)
    (raiz / "app.py").write_text("app.run(debug=True)\n", encoding="utf-8")
    r = _gate(raiz, base)
    assert r.passed and r.baseline_resolved == 1


def test_fingerprint_ignora_espacos_e_numero_da_linha(projeto):
    raiz = projeto({"a.py": "x   =   1\n", "b.py": "\n\nx = 1\n"})
    cache = sg.LineCache(str(raiz))
    f1 = sg.Finding("t", "HIGH", "m", "a.py", 1, "R")
    f2 = sg.Finding("t", "HIGH", "m", "a.py", 1, "R")
    assert sg.fingerprint(f1, cache) == sg.fingerprint(f2, cache)
    outro_arquivo = sg.Finding("t", "HIGH", "m", "b.py", 3, "R")
    assert sg.fingerprint(f1, cache) != sg.fingerprint(outro_arquivo, cache)
