"""Configuração compartilhada dos testes do Security Gate."""

import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

import security_gate as sg  # noqa: E402

SCRIPT = RAIZ / "security_gate.py"


@pytest.fixture(autouse=True)
def estado_limpo():
    """Cada teste começa com o estado global zerado e restaurado no fim."""
    quiet, desligadas = sg._QUIET, set(sg._CUSTOM_DISABLED)
    scanners = dict(sg.SCANNERS)
    sg._QUIET = True
    sg._CUSTOM_DISABLED.clear()
    yield
    sg._QUIET = quiet
    sg._CUSTOM_DISABLED.clear()
    sg._CUSTOM_DISABLED.update(desligadas)
    sg.SCANNERS.clear()
    sg.SCANNERS.update(scanners)


@pytest.fixture
def projeto(tmp_path):
    """Cria arquivos num projeto temporário: projeto({"app.py": "..."})."""

    def _criar(arquivos: dict[str, str]) -> Path:
        for nome, conteudo in arquivos.items():
            caminho = tmp_path / nome
            caminho.parent.mkdir(parents=True, exist_ok=True)
            caminho.write_text(conteudo, encoding="utf-8")
        return tmp_path

    return _criar


@pytest.fixture
def cli():
    """Roda o security_gate.py como o usuário rodaria (processo separado)."""

    def _rodar(*args, cwd=None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=cwd, check=False, timeout=120,
        )

    return _rodar


def rodar_custom(raiz: Path) -> list:
    return sg.run_custom(sg.ScanContext(root=str(raiz)))


def regras(achados) -> set[str]:
    return {f.rule for f in achados}
