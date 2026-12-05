"""Linha de comando de ponta a ponta: exatamente como o usuário roda."""

import json

import pytest

import security_gate as sg

RUIM = "app.secret_key = 'abcd1234'\napp.run(debug=True)\n"


@pytest.fixture
def ruim(projeto):
    return projeto({".gitignore": ".env\n", "app.py": RUIM})


@pytest.fixture
def bom(projeto):
    return projeto({".gitignore": ".env\n", "app.py": "import os\napp.secret_key = os.environ['K']\n"})


def test_versao(cli):
    r = cli("--version")
    assert r.returncode == 0 and sg.__version__ in r.stdout


def test_self_test_embutido(cli):
    r = cli("--self-test")
    assert r.returncode == 0 and "Todos os testes passaram" in r.stdout


def test_list_rules(cli):
    r = cli("--list-rules")
    assert r.returncode == 0 and "SG015" in r.stdout


def test_exit_0_quando_passa(cli, bom):
    r = cli(bom, "--only", "custom")
    assert r.returncode == 0 and "PASSOU" in r.stdout


def test_exit_1_quando_reprova(cli, ruim):
    r = cli(ruim, "--only", "custom")
    assert r.returncode == 1 and "REPROVOU" in r.stdout and "SG002" in r.stdout


def test_exit_2_erros_de_uso(cli, ruim, tmp_path):
    assert cli(tmp_path / "nao_existe").returncode == 2
    assert cli(ruim, "--fail-on", "GRAVISSIMO").returncode == 2
    assert cli(ruim, "--timeout", "0").returncode == 2
    assert cli(ruim, "--jobs", "0").returncode == 2
    assert cli(ruim, "--timeout", "-5").returncode == 2
    assert cli(ruim, "--changed", "--baseline-create").returncode == 2


def test_exit_3_nenhum_scanner(cli, ruim):
    assert cli(ruim, "--only", "inexistente").returncode == 3


def test_todos_os_relatorios(cli, ruim):
    r = cli(ruim, "--only", "custom", "--report-json", ruim / "r.json", "--report-md", ruim / "r.md",
            "--report-html", ruim / "r.html", "--sarif", ruim / "r.sarif",
            "--ai-prompt", ruim / "ia.txt")
    assert r.returncode == 1
    assert json.loads((ruim / "r.json").read_text(encoding="utf-8"))["resultado"] == "REPROVOU"
    assert json.loads((ruim / "r.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert "<!DOCTYPE html>" in (ruim / "r.html").read_text(encoding="utf-8")
    assert "PROBLEMAS BLOQUEANTES" in (ruim / "ia.txt").read_text(encoding="utf-8")
    assert "Relatório do Security Gate" in (ruim / "r.md").read_text(encoding="utf-8")


def test_quiet_mostra_so_o_resultado(cli, ruim):
    linhas = [x for x in cli(ruim, "--only", "custom", "--quiet").stdout.splitlines() if x.strip()]
    assert len(linhas) == 1 and "REPROVOU" in linhas[0]


def test_baseline_pela_cli(cli, ruim):
    assert cli(ruim, "--only", "custom", "--baseline-create").returncode == 0
    assert (ruim / sg.BASELINE_NAME).exists()
    assert cli(ruim, "--only", "custom").returncode == 0               # antigos não reprovam
    assert cli(ruim, "--only", "custom", "--no-baseline").returncode == 1


def test_config_toml_e_prioridade_da_cli(cli, ruim):
    assert cli(ruim, "--init-config").returncode == 0
    toml = ruim / sg.CONFIG_NAME
    texto = toml.read_text(encoding="utf-8").replace('ignore = []', 'ignore = ["SG001", "SG002"]')
    toml.write_text(texto, encoding="utf-8")
    assert cli(ruim, "--only", "custom").returncode == 0               # .toml ignora as duas
    assert cli(ruim, "--only", "custom", "--no-config").returncode == 1
    r = cli(ruim, "--init-config")                                     # não sobrescreve
    assert "Já existe" in r.stdout and "SG002" in toml.read_text(encoding="utf-8")


def test_init_ci(cli, projeto):
    raiz = projeto({"app.py": "x = 1\n"})
    assert cli(raiz, "--init-ci").returncode == 0
    wf = raiz / ".github" / "workflows" / "security-gate.yml"
    assert wf.exists() and (raiz / "security_gate.py").exists()
    yaml = pytest.importorskip("yaml")
    passos = yaml.safe_load(wf.read_text(encoding="utf-8"))["jobs"]["security-gate"]["steps"]
    usos = [p.get("uses", "") for p in passos]
    assert "github/codeql-action/upload-sarif@v4" in usos and "actions/checkout@v6" in usos


def test_changed_fora_de_repositorio(cli, ruim):
    r = cli(ruim, "--changed")
    assert r.returncode == 2 and "não é um repositório git" in r.stdout
