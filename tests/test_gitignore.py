"""Arquivos que o .gitignore ignora (backups, .env, dados locais) não reprovam."""

import shutil
import subprocess

import pytest

import security_gate as sg

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git não instalado")


@pytest.fixture
def repo(projeto):
    raiz = projeto({
        ".gitignore": "_backup/\nlocal.py\n.env\n",
        "app.py": "CORS(app)\n",
        "_backup/app.py": "app.run(debug=True)\n",
        "_backup/sub/velho.sql": "create table a (id int);\n",
        ".env": "SECRET=1\n",
        "local.py": "app.secret_key = 'abcd1234'\n",
        "pasta com espaço/ação.py": "DEBUG = True\n",
    })
    subprocess.run(["git", "init", "-q"], cwd=raiz, check=True)
    return raiz


def test_lista_caminhos_ignorados(repo):
    ign = sg.git_ignored_paths(str(repo))
    assert "_backup/" in ign and "local.py" in ign
    assert not any("ação" in x for x in ign)


def test_is_gitignored():
    ign = {"_backup/", "local.py", "a/b/"}
    assert sg._is_gitignored("_backup/sub/x.py", ign)
    assert sg._is_gitignored("local.py", ign)
    assert sg._is_gitignored("a/b/c.py", ign)
    assert not sg._is_gitignored("a/c.py", ign)
    assert not sg._is_gitignored("meu_backup/x.py", ign)
    assert not sg._is_gitignored("(projeto)", ign)


def test_custom_pula_ignorados(repo):
    ctx = sg.ScanContext(root=str(repo), gitignored=sg.git_ignored_paths(str(repo)))
    arquivos = {f.file for f in sg.run_custom(ctx)}
    assert arquivos == {"app.py", "pasta com espaço/ação.py"}


def test_gate_filtra_achados_de_outros_scanners(repo):
    """Scanner externo (bandit, gitleaks...) que acusou arquivo ignorado: não conta."""
    sg.SCANNERS["falso"] = (None, lambda ctx: [
        sg.Finding("falso", "CRITICAL", "segredo", ".env", 1, "x"),
        sg.Finding("falso", "HIGH", "debug", "_backup/app.py", 1, "y"),
        sg.Finding("falso", "HIGH", "real", "app.py", 1, "z"),
    ])
    ctx = sg.ScanContext(root=str(repo), gitignored=sg.git_ignored_paths(str(repo)))
    r = sg.run_gate(ctx, ["HIGH"], ["falso"])
    assert [f.file for f in r.findings] == ["app.py"] and r.gitignored_count == 2


def test_sem_git_nao_filtra(projeto):
    raiz = projeto({".gitignore": "_backup/\n", "_backup/a.py": "DEBUG = True\n"})
    assert sg.git_ignored_paths(str(raiz)) == set()


def test_cli_no_gitignore(repo, cli):
    com = cli(repo, "--only", "custom", "--no-baseline", "--no-config")
    sem = cli(repo, "--only", "custom", "--no-baseline", "--no-config", "--no-gitignore")
    assert "_backup/app.py" not in com.stdout and "_backup/app.py" in sem.stdout


def test_config_desliga(repo, cli):
    (repo / "security_gate.toml").write_text("[gate]\ngitignore = false\n", encoding="utf-8")
    r = cli(repo, "--only", "custom", "--no-baseline")
    assert "_backup/app.py" in r.stdout
