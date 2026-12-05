"""Modo --changed: só arquivos alterados (git)."""

import shutil
import subprocess

import pytest

import security_gate as sg

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git não instalado")


def _git(raiz, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false",
                    "-C", str(raiz), *args], check=True, capture_output=True)


@pytest.fixture
def repo(projeto):
    raiz = projeto({".gitignore": ".env\n", "velho.py": "app.run(debug=True)\n",
                    "apagar.py": "x = 1\n"})
    _git(raiz, "init", "-q")
    _git(raiz, "add", "-A")
    _git(raiz, "commit", "-q", "-m", "inicial")
    return raiz


def test_lista_novos_e_alterados_com_acento(repo):
    (repo / "pasta com espaço").mkdir()
    (repo / "pasta com espaço" / "ação.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "velho.py").write_text("app.run(debug=True)\ny = 2\n", encoding="utf-8")
    (repo / "apagar.py").unlink()
    alterados = sg.git_changed_files(str(repo), "HEAD", [])
    assert alterados == ["pasta com espaço/ação.py", "velho.py"]


def test_sem_mudancas(repo):
    assert sg.git_changed_files(str(repo), "HEAD", []) == []


def test_respeita_exclude(repo):
    (repo / "venv").mkdir()
    (repo / "venv" / "x.py").write_text("x", encoding="utf-8")
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    assert sg.git_changed_files(str(repo), "HEAD", ["venv"]) == []


def test_so_analisa_o_que_mudou(repo):
    (repo / "novo.py").write_text("app.secret_key = 'abcd1234'\n", encoding="utf-8")
    ctx = sg.ScanContext(root=str(repo), changed=sg.git_changed_files(str(repo), "HEAD", []))
    r = sg.run_gate(ctx, sg.DEFAULT_FAIL_ON, ["custom"])
    assert [f.file for f in r.findings] == ["novo.py"]   # o debug=True do velho.py fica de fora


def test_dependencias_so_rodam_se_mudaram(repo):
    ctx = sg.ScanContext(root=str(repo), changed=["app.py"])
    assert not ctx.deps_changed()
    assert sg.ScanContext(root=str(repo), changed=["requirements-dev.txt"]).deps_changed()
    assert sg.ScanContext(root=str(repo), changed=["web/package-lock.json"]).deps_changed()


def test_referencia_invalida(repo):
    with pytest.raises(sg.GateError, match="referência git inválida"):
        sg.git_changed_files(str(repo), "branch-que-nao-existe", [])


def test_fora_de_repositorio(tmp_path):
    with pytest.raises(sg.GateError, match="não é um repositório git"):
        sg.git_changed_files(str(tmp_path), "HEAD", [])


def test_repositorio_sem_commits(projeto):
    raiz = projeto({"a.py": "x = 1\n"})
    _git(raiz, "init", "-q")
    assert sg.git_changed_files(str(raiz), "HEAD", []) == ["a.py"]
