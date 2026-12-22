#!/usr/bin/env python3
"""
security_gate.py — Portão de Segurança (Security Gate)  v5.1
============================================================

Orquestrador que roda várias ferramentas de teste de segurança sobre um
projeto, junta os resultados e decide: PASSOU ou REPROVOU.

Fluxo:
    código -> escanear -> decidir (política) -> PASS / FAIL (+ relatório)

Se REPROVAR, lista o que corrigir e sai com código 1 (para pipeline/CI ou
loop de correção com IA). Se PASSAR, sai com 0.

Scanners:
    - custom       -> REGRAS PRÓPRIAS p/ Flask/Supabase (embutido, não instala nada)
    - bandit       -> falhas no código Python
    - semgrep      -> regras de segurança multi-linguagem + fluxo de dado (taint)
    - pip-audit    -> dependências Python com vulnerabilidade conhecida
    - osv-scanner  -> dependências Python E JavaScript (base OSV do Google)
    - gitleaks     -> segredos vazados (API keys, tokens, senhas)

O gate detecta o que está instalado e pula o resto, avisando.
É uma triagem forte, não uma garantia absoluta.

Uso:
    python security_gate.py <caminho_do_projeto>
    python security_gate.py . --exclude --ai-prompt corrigir.txt
    python security_gate.py . --init-config          (cria security_gate.toml)
    python security_gate.py --list-rules             (mostra as regras próprias)
    python security_gate.py --self-test              (testa a lógica sem scanners)

Novidades da v4 (todas OPCIONAIS — sem usar, funciona igual à v3):
    --baseline-create          registra os problemas que JÁ existem; depois disso
                               só problemas NOVOS reprovam
    # gate: ignore SG001       comentário na linha (ou na linha de cima) que
                               marca um falso alarme direto no código
    --changed [REF]            analisa só os arquivos alterados (git)
    --timeout N / --jobs N     scanners em paralelo, com tempo limite
    --strict                   se um scanner der erro/estourar o tempo, REPROVA

Novidades da v5 (todas OPCIONAIS):
    --sarif resultado.sarif    formato padrão da indústria (VS Code, GitHub Security)
    --report-html relatorio.html   página com gráfico, filtros e busca
    --init-ci                  cria o workflow do GitHub Actions no projeto

Instalação como comando (v5.1, opcional):
    pip install .              (dentro da pasta do projeto do gate)
    security-gate . --exclude  (funciona em qualquer pasta)
O arquivo único continua funcionando sozinho: python security_gate.py .

Opções da linha de comando sempre têm prioridade sobre o security_gate.toml.
"""

import argparse
import ast
import base64
import contextlib
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tokenize
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import NamedTuple
from collections.abc import Callable
from urllib.parse import quote

__version__ = "5.20.0"

# --------------------------------------------------------------------------- #
# Saída em UTF-8 (evita erro de símbolos no terminal do Windows)
# --------------------------------------------------------------------------- #
for _stream in (sys.stdout, sys.stderr):
    with contextlib.suppress(AttributeError, ValueError):
        _stream.reconfigure(encoding="utf-8", errors="replace")

# --------------------------------------------------------------------------- #
# Constantes
# --------------------------------------------------------------------------- #
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DEFAULT_FAIL_ON = ["HIGH", "CRITICAL"]
CONFIG_NAME = "security_gate.toml"
BASELINE_NAME = "security_gate_baseline.json"
DEFAULT_TIMEOUT = 300  # segundos por scanner

# Pastas que normalmente só geram ruído. Usadas com --exclude (sem nomes)
# ou exclude = true no security_gate.toml. As regras próprias (custom)
# SEMPRE ignoram essas pastas, para não escanear bibliotecas de terceiros.
DEFAULT_EXCLUDES = ["venv", ".venv", "env", "node_modules", ".git",
                    "__pycache__", "build", "dist", ".mypy_cache", ".pytest_cache",
                    # saída de build dos frameworks de front-end (código gerado)
                    ".next", ".nuxt", ".svelte-kit", ".output", ".vercel", ".turbo",
                    "coverage"]

# Arquivos de dependências (no modo --changed, os scanners de dependência
# só rodam se algum destes mudou)
DEP_FILES = {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "poetry.lock",
             "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg", "package.json",
             "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}


class C:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    GRAY = "\033[90m"
    BOLD = "\033[1m"
    END = "\033[0m"

    @classmethod
    def off(cls):
        for k in ("GREEN", "RED", "YELLOW", "CYAN", "GRAY", "BOLD", "END"):
            setattr(cls, k, "")


if not sys.stdout.isatty():
    C.off()

_QUIET = False
# Regras próprias desligadas (vem do [custom] disable do .toml)
_CUSTOM_DISABLED: set[str] = set()


# --------------------------------------------------------------------------- #
# Idioma: português (padrão) ou inglês (--lang en)
# --------------------------------------------------------------------------- #
# O texto original fica em português no código; a tradução está em _EN
# (perto do fim do arquivo), com o texto em português como chave.
#   T("texto {x}", x=1)  -> traduz na hora (tela, relatórios, ajuda)
#   M("texto {x}", x=1)  -> mensagem de achado: continua em português até o
#                           fim do run_gate (o baseline usa o texto original)
#                           e só então vira inglês (traduzir_achados).
LANGS = ("pt", "en")
_LANG = "pt"


def set_lang(lang: str) -> None:
    global _LANG
    _LANG = lang if lang in LANGS else "pt"


def _en(texto: str) -> str:
    return _EN.get(texto, texto) if _LANG == "en" else texto


def T(texto: str, **kw) -> str:
    """Texto de tela no idioma escolhido."""
    t = _en(texto)
    return t.format(**kw) if kw else t


class Texto(str):
    """Mensagem de achado em português que lembra como traduzir cada pedaço."""
    partes: tuple = ()

    def __add__(self, outro: str) -> "Texto":
        return _texto(str(self) + str(outro), _partes(self) + _partes(outro))

    def __radd__(self, outro: str) -> "Texto":
        return _texto(str(outro) + str(self), _partes(outro) + _partes(self))

    def __reduce__(self):  # copy/asdict/pickle viram str comum
        return (str, (str(self),))

    def traduzido(self) -> str:
        return "".join(_en(k).format(**kw) if kw else _en(k) for k, kw in self.partes)


def _partes(s: str) -> tuple:
    return s.partes if isinstance(s, Texto) else ((str(s), {}),)


def _texto(valor: str, partes: tuple) -> Texto:
    t = Texto(valor)
    t.partes = partes
    return t


def M(texto: str, **kw) -> Texto:
    """Mensagem/dica de achado: português agora, traduzida no fim do run_gate."""
    return _texto(texto.format(**kw) if kw else texto, ((texto, kw),))


def traduzir(s: str) -> str:
    if _LANG == "pt" or not s:
        return str(s)
    return s.traduzido() if isinstance(s, Texto) else _en(s)


def log(msg: str) -> None:
    """Mensagens de progresso (somem com --quiet)."""
    if not _QUIET:
        print(msg)


class GateError(Exception):
    """Erro de uso/ambiente que deve parar o gate (exit 2)."""


class ScannerSkip(Exception):
    """Um scanner decidiu não rodar (ex: nada relevante mudou)."""


class ScannerError(Exception):
    """O scanner rodou mas quebrou: NÃO pode virar '0 achados' (falso PASSOU)."""


class ScannerParcial(Exception):
    """O scanner conferiu só uma parte: os achados valem, mas o resultado fica incompleto."""

    def __init__(self, motivo: str, achados: list):
        super().__init__(motivo)
        self.achados = achados


# --------------------------------------------------------------------------- #
# Modelos
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    tool: str          # qual ferramenta achou
    severity: str      # INFO / LOW / MEDIUM / HIGH / CRITICAL
    message: str       # descrição curta do problema
    file: str = ""     # arquivo (relativo à raiz do projeto, após normalização)
    line: int = 0      # linha
    rule: str = ""     # id da regra (ex: B105, SG001, GHSA-..., generic-api-key)
    fix: str = ""      # dica de correção (quando houver)
    also: list["Finding"] = field(default_factory=list)  # mesmo problema, outros scanners
    package: str = ""  # dependência vulnerável (pip-audit / osv-scanner)
    aliases: list[str] = field(default_factory=list)  # ids da vuln: PYSEC, CVE, GHSA...
    fix_version: str = ""  # menor versão que corrige (dependências)
    indirect: bool = False  # dependência que vem de outro pacote
    cwe: str = ""      # classificação CWE (ex: CWE-89)
    owasp: str = ""    # categoria do OWASP Top 10 2021 (ex: A03:2021)
    # exploração real (só dependências): CISA KEV e EPSS
    kev: bool = False                    # está no catálogo de vulnerabilidades exploradas da CISA
    epss: float | None = None            # chance de exploração nos próximos 30 dias (0 a 1)
    epss_percentile: float | None = None
    epss_high: bool = False              # EPSS no limiar ou acima (epss_threshold)
    original_severity: str = ""          # gravidade antes de subir por KEV/EPSS

    def exploited(self) -> bool:
        """Merece o alerta ⚠: explorada de verdade ou com EPSS alto."""
        return self.kev or self.epss_high

    def sev_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity.upper(), 0)

    def location(self) -> str:
        if not self.file:
            return ""
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass
class ScanContext:
    """O que cada scanner recebe."""
    root: str                          # pasta do projeto
    excludes: list[str] = field(default_factory=list)
    changed: list[str] | None = None   # None = projeto todo; lista = só esses arquivos
    timeout: int = DEFAULT_TIMEOUT
    gitignored: set[str] | None = None  # caminhos que o .gitignore ignora (None = não filtra)
    semgrep_taint: bool = True          # semgrep roda também as regras de fluxo de dado
    supabase_url: str = ""              # --supabase-live: projeto a testar ao vivo
    supabase_key: str = ""              # chave anon/publishable (pública)
    supabase_public: set[str] = field(default_factory=set)  # tabelas/buckets públicos de propósito
    examples_low: bool = True           # examples/, demo/, tutorial/... só avisam (LOW)
    exploit_intel: bool = False         # consulta CISA KEV e EPSS para as dependências (a CLI liga)
    epss_threshold: float = 0.1         # EPSS a partir do qual a dependência sobe para HIGH

    def changed_abs(self, exts: set[str] | None = None) -> list[str]:
        """Arquivos alterados (caminho completo), filtrando por extensão."""
        if self.changed is None:
            return []
        saida = []
        for rel in self.changed:
            if exts and Path(rel).suffix.lower() not in exts:
                continue
            saida.append(str(Path(self.root) / rel))
        return saida

    def deps_changed(self) -> bool:
        if self.changed is None:
            return True
        for rel in self.changed:
            nome = Path(rel).name
            if nome in DEP_FILES or (nome.startswith("requirements") and nome.endswith(".txt")):
                return True
        return False


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _run(cmd: list[str], timeout: int | None = None) -> subprocess.CompletedProcess:
    """
    Scanners saem com código != 0 quando ACHAM algo; isso não é erro.
    Se passar do tempo limite, levanta subprocess.TimeoutExpired.
    """
    return subprocess.run(cmd, capture_output=True, text=True, check=False,
                          encoding="utf-8", errors="replace", timeout=timeout)


def _erro_curto(cp: subprocess.CompletedProcess) -> str:
    """A linha de erro mais útil da saída de um scanner (para o relatório)."""
    linhas = [x.strip() for x in ((cp.stderr or "") + "\n" + (cp.stdout or "")).splitlines()
              if x.strip()]
    boa = next((x for x in linhas if re.search(r"(?i)\berror\b|\bfailed\b|\bfalh", x)),
               linhas[-1] if linhas else "")
    boa = re.sub(r"^(ERROR|WARNING):[\w.]+:\s*", "", boa)
    boa = re.sub(r"^internal pip failure:\s*(ERROR:\s*)?", "", boa)
    boa = boa if len(boa) <= 200 else boa[:197] + "..."
    return T("saiu com código {codigo}", codigo=cp.returncode) + (f": {boa}" if boa else "")


def _json_do_scanner(cp: subprocess.CompletedProcess):
    """
    Lê o JSON que o scanner imprimiu. Saída vazia só vale como 'nada achado'
    se o scanner terminou com código 0; senão é erro (e não um falso PASSOU).
    """
    texto = (cp.stdout or "").strip()
    if not texto:
        if cp.returncode == 0:
            return {}
        raise ScannerError(_erro_curto(cp))
    try:
        return json.loads(texto)
    except json.JSONDecodeError:
        raise ScannerError(_erro_curto(cp)) from None


def _ver_key(v: str) -> tuple:
    """Chave para comparar versões: '10.3.0' > '10.2.0'; '2.0rc1' < '2.0'."""
    partes = re.findall(r"\d+|[A-Za-z]+", v or "")
    return tuple((1, int(x)) if x.isdigit() else (0, x.lower()) for x in partes) + ((1, -1),)


def _pkg_regex(nome: str) -> re.Pattern:
    corpo = r"[-_.]".join(re.escape(x) for x in re.split(r"[-_.]+", nome) if x)
    return re.compile(r"""(?i)(^|["'\s])""" + corpo + r"""(?=["'\s=<>!~\[;:@,]|$)""")


_MANIFESTOS = {"requirements.txt", "pyproject.toml", "pipfile", "setup.cfg", "setup.py",
               "package.json"}


def _pyproject_com_dependencias(caminho: Path) -> bool:
    """pyproject.toml com a tabela [project] (PEP 621), que o pip-audit sabe auditar."""
    try:
        texto = caminho.read_text(encoding="utf-8-sig", errors="ignore")
    except OSError:
        return False
    return re.search(r"(?m)^\s*\[project\]\s*(#.*)?$", texto) is not None

def _dep_line(caminho: str, nome: str, cache: dict) -> tuple[int, bool]:
    """
    (linha onde o pacote aparece no arquivo, é indireta?). Indireta = o arquivo
    é uma lista de dependências escrita à mão e o pacote não está nela.
    """
    if caminho not in cache:
        try:
            cache[caminho] = Path(caminho).read_text(encoding="utf-8-sig",
                                                     errors="ignore").splitlines()
        except OSError:
            cache[caminho] = None
    linhas = cache[caminho]
    if linhas is None:
        return 0, False
    rx = _pkg_regex(nome)
    for n, linha in enumerate(linhas, 1):
        codigo = linha.split("#", 1)[0] if not caminho.endswith(".json") else linha
        if rx.search(codigo):
            return n, False
    base = Path(caminho).name.lower()
    manifesto = base in _MANIFESTOS or (base.startswith("requirements") and base.endswith(".txt"))
    return 0, manifesto


def _osv_fixed(vuln: dict, nome: str, versao: str) -> str:
    """Menor versão corrigida, acima da instalada, segundo a base OSV."""
    alvo = _pkg_key(nome)
    fixas = []
    for af in vuln.get("affected", []) or []:
        if _pkg_key((af.get("package") or {}).get("name", "")) != alvo:
            continue
        for rg in af.get("ranges", []) or []:
            fixas += [e["fixed"] for e in rg.get("events", []) or [] if e.get("fixed")]
    acima = [v for v in fixas if _ver_key(v) > _ver_key(versao)]
    return min(acima, key=_ver_key) if acima else ""


def _posix(p: str) -> str:
    return p.replace("\\", "/")


def _in_excluded(path_str: str, excludes: list[str]) -> bool:
    if not excludes:
        return False
    partes = set(Path(_posix(path_str)).parts)
    return bool(partes.intersection(excludes))


def _normalize_file(f: str, root_abs: Path, cwd: Path) -> str:
    """Converte o caminho que cada ferramenta devolve para 'relativo à raiz'."""
    if not f or f.startswith("("):
        return f
    p = Path(f)
    candidatos = [p] if p.is_absolute() else [root_abs / p, cwd / p]
    for c in candidatos:
        try:
            if c.exists():
                rel = os.path.relpath(c.resolve(), root_abs)
                if not rel.startswith(".."):
                    return _posix(rel)
        except (OSError, ValueError):
            continue
    return _posix(f)


class LineCache:
    """Lê (uma vez só) as linhas dos arquivos do projeto."""

    def __init__(self, root: str):
        self.root = Path(root)
        self._cache: dict[str, list[str]] = {}

    def lines(self, rel: str) -> list[str]:
        if rel not in self._cache:
            try:
                p = self.root / rel
                if p.is_file() and p.stat().st_size <= 5_000_000:
                    # utf-8-sig: tira o BOM que o Windows põe no início (Bloco de Notas, PowerShell)
                    self._cache[rel] = p.read_text(encoding="utf-8-sig", errors="ignore").splitlines()
                else:
                    self._cache[rel] = []
            except OSError:
                self._cache[rel] = []
        return self._cache[rel]

    def line(self, rel: str, n: int) -> str:
        ls = self.lines(rel)
        return ls[n - 1] if 0 < n <= len(ls) else ""


# =========================================================================== #
# REGRAS PRÓPRIAS (scanner "custom") — Flask / Supabase / front-end
# =========================================================================== #
PY_EXT = {".py"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".astro"}
FRONT_EXT = JS_EXT | {".html", ".htm"}
TEMPLATE_EXT = {".html", ".htm", ".jinja", ".jinja2", ".j2"}
SQL_EXT = {".sql"}
TEXT_EXT = PY_EXT | FRONT_EXT | TEMPLATE_EXT | SQL_EXT | {".json", ".yaml", ".yml", ".toml",
                                                ".cfg", ".ini", ".txt", ".md",
                                                ".dockerfile"}
MAX_FILE_BYTES = 1_000_000

# texto fixo em JS: '...', "..." ou `...` sem ${...} (não é XSS)
_JS_TEXTO_FIXO = r"""('[^'\n]*'|"[^"\n]*"|`[^`$]*`)"""
# ... um ou mais textos fixos somados, ou escolhidos por ternário (cond ? 'a' : 'b').
# A condição não pode ter parêntese aberto: em nome + (x ? 'a' : 'b') o nome é dinâmico.
_JS_SOMA_FIXA = _JS_TEXTO_FIXO + r"(\s*\+\s*" + _JS_TEXTO_FIXO + r")*"
_JS_CONDICAO = (r"""(?:[^?;:,()'"`\n]|\?[.?]|'[^'\n]*'|"[^"\n]*\""""
                r"""|\((?:[^()'"`\n]|'[^'\n]*'|"[^"\n]*"|\([^()'"`\n]*\))*\))+""")
# sem \s* depois do ':' (a condição já aceita espaço): duas opções ali = custo exponencial
_JS_SO_FIXO = (r"(?:" + _JS_CONDICAO + r"\?\s*" + _JS_SOMA_FIXA + r"\s*:)*\s*" + _JS_SOMA_FIXA)
_INNER_HTML_RE = re.compile(r"\.(inner|outer)HTML\s*\+?=(?!=)")
# expressão {{ ... }} do Jinja (não o {{ __html: ... }} do React)
_JINJA_EXPR_RE = re.compile(r"\{\{(?!\s*__html\b)[^{}]*?\}\}")
# linha que termina pedindo o valor na linha seguinte: '=', '+=', '(', ',' ou ':'
_LINHA_CONTINUA_RE = re.compile(r"(\+?=|[(,:])\s*$")

LINE_RULES = [
    {
        "id": "SG001", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"\.run\([^)]*debug\s*=\s*True"
                         r"|^\s*(app\.)?(config\[['\"]DEBUG['\"]\]|DEBUG)\s*=\s*True"),
        "msg": "Flask com debug=True (expõe console que executa código no servidor)",
        "fix": "Use debug=os.getenv('FLASK_DEBUG') == '1' e nunca ligue debug em produção.",
    },
    {
        "id": "SG002", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"""(?i)secret_key['"]?\]?\s*=\s*['"][^'"]{4,}['"]"""),
        "msg": "SECRET_KEY fixa no código (permite forjar sessões/cookies)",
        "fix": "Leia de variável de ambiente: app.secret_key = os.environ['SECRET_KEY'].",
    },
    {
        "id": "SG003", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"""create_client\(\s*['"]https?://[^'"]+['"]\s*,\s*['"]eyJ"""
                         r"""|(?i:supabase_?\w*(key|anon|service)\w*)\s*=\s*['"]eyJ[\w-]+\."""),
        "segredo": True,
        "msg": "Chave do Supabase escrita direto no código Python",
        "fix": "Mova SUPABASE_URL e SUPABASE_KEY para o .env e use os.getenv().",
    },
    {
        "id": "SG004", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"""\.execute\(\s*(f['"]|['"][^'"]*['"]\s*(%|\+|\.format))"""),
        "msg": "SQL montado com f-string/concatenação (risco de SQL injection)",
        "fix": "Use parâmetros: cursor.execute('... WHERE id = ?', (valor,)).",
    },
    {
        "id": "SG005", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"render_template_string\(\s*(f['\"]|[^)]*\+)"),
        "msg": "render_template_string com texto montado (risco de SSTI: execução de código)",
        "fix": "Use render_template() com arquivo .html e passe dados como variáveis.",
    },
    {
        "id": "SG006", "sev": "MEDIUM", "ext": PY_EXT,
        "re": re.compile(r"render_template_string\("),
        # a própria definição (def render_template_string(...)) não é uso
        "unless": re.compile(r"render_template_string\(\s*(f['\"]|[^)]*\+)"
                             r"|\bdef\s+render_template_string\("),
        "msg": "Uso de render_template_string (confira se não recebe dado do usuário)",
        "fix": "Prefira render_template() com arquivo .html.",
    },
    {
        "id": "SG007", "sev": "MEDIUM", "ext": PY_EXT,
        "re": re.compile(r"""CORS\(\s*\w+\s*\)|origins\s*=\s*['"]\*['"]"""),
        "msg": "CORS aberto para qualquer site",
        "fix": "Restrinja: CORS(app, origins=['https://seu-dominio.com']).",
    },
    {
        "id": "SG008", "sev": "MEDIUM", "ext": PY_EXT,
        "re": re.compile(r"""SESSION_COOKIE_(SECURE|HTTPONLY)['"]?\]?\s*=\s*False"""),
        "msg": "Cookie de sessão sem proteção (SECURE/HTTPONLY = False)",
        "fix": "Em produção use SESSION_COOKIE_SECURE = True e SESSION_COOKIE_HTTPONLY = True.",
    },
    {
        "id": "SG009", "sev": "MEDIUM", "ext": PY_EXT,
        "re": re.compile(r"(?<![\w.])verify\s*=\s*False"),
        # jwt.decode(verify=False) é o SG019; 'def f(verify=False)' é só o valor padrão
        "unless": re.compile(r"jwt\.decode\(|^\s*(async\s+)?def\s"),
        "msg": "Verificação de certificado SSL desligada (verify=False)",
        "fix": "Remova verify=False; se for certificado próprio, aponte verify='caminho/ca.pem'.",
    },
    {
        "id": "SG010", "sev": "MEDIUM", "ext": TEMPLATE_EXT,
        # só dentro de {{ ... }} / {% ... %}: o texto da página pode só citar "|safe"
        "re": re.compile(r"\{[{%][^}]*?\|\s*safe\b"),
        # tojson já escapa < > & ' — o |safe depois dele é seguro (padrão do Flask)
        "strip": re.compile(r"\btojson\s*\|\s*safe\b"),
        "msg": "Filtro |safe no template (desliga a proteção contra XSS)",
        "fix": "Só use |safe em conteúdo que você mesmo gerou, nunca em texto do usuário.",
    },
    {
        "id": "SG011", "sev": "CRITICAL", "ext": TEXT_EXT,
        # (?<!...) e o dígito obrigatório: 'asterisk-linking-protocols' não é chave
        "re": re.compile(r"(?<![A-Za-z0-9_-])(sk-(proj|ant|svcacct|admin)-[A-Za-z0-9_-]{20,}"
                         r"|sk-(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{20,}"
                         r"|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{20,})"),
        "segredo": True,
        "msg": "Chave de API (OpenAI/Gemini/Anthropic/Stripe) escrita no código",
        "fix": "Revogue essa chave no painel do serviço, gere outra e guarde só no .env.",
    },
    {
        "id": "SG012", "sev": "HIGH", "ext": FRONT_EXT,
        "re": re.compile(r"service_role"),
        "msg": "Menção a service_role no front-end (essa chave nunca pode ir pro navegador)",
        "fix": "No front-end use só a chave anon + RLS ligado; service_role fica no back-end.",
    },
    {
        "id": "SG016", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"""os\.(system|popen)\(\s*(f['"]|[^)]*(\+|%|\.format))"""
                         r"""|subprocess\.\w+\(\s*(f['"]|['"][^'"]*['"]\s*(\+|%|\.format))"""
                         r"""[^)]*shell\s*=\s*True"""),
        "msg": "Comando do sistema montado com texto (risco de command injection)",
        "fix": "Use subprocess.run(['programa', arg1, arg2]) com lista e sem shell=True.",
    },
    {
        "id": "SG017", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"\b(eval|exec)\([^)]*(request\.|input\()"),
        "msg": "eval/exec com dado do usuário (executa qualquer código no servidor)",
        "fix": "Nunca use eval/exec em dado externo; para números/listas use json.loads ou "
               "ast.literal_eval.",
    },
    {
        "id": "SG018", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"pickle\.loads?\([^)]*request\."),
        "msg": "Desserialização insegura (pickle/yaml.load podem executar código)",
        "fix": "Use json para dados externos; para YAML use yaml.safe_load().",
    },
    {
        # mesma regra, parte do YAML: o ruamel.yaml (YAML().load) é seguro por padrão
        "id": "SG018", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"yaml\.(unsafe_)?load\((?![^)]*Loader\s*=\s*(yaml\.)?C?SafeLoader)"),
        "unless_file": re.compile(r"(?m)^\s*(from|import)\s+ruamel\b"),
        "msg": "Desserialização insegura (pickle/yaml.load podem executar código)",
        "fix": "Use json para dados externos; para YAML use yaml.safe_load().",
    },
    {
        "id": "SG019", "sev": "HIGH", "ext": PY_EXT | FRONT_EXT,
        "re": re.compile(r"""['"]?verify_signature['"]?\s*:\s*False"""
                         r"""|algorithms\s*=\s*\[\s*['"]none['"]"""
                         r"""|jwt\.decode\([^)]*verify\s*=\s*False"""),
        "msg": "Verificação do JWT desligada (qualquer um forja um token válido)",
        "fix": "Valide sempre: jwt.decode(token, CHAVE, algorithms=['HS256']).",
    },
    {
        "id": "SG020", "sev": "MEDIUM", "ext": PY_EXT,
        "re": re.compile(r"redirect\(\s*request\.(args|form|values)\b"),
        "msg": "Redirect para endereço vindo do usuário (open redirect, usado em phishing)",
        "fix": "Só redirecione para caminhos internos: confira que começa com '/' e não com '//', "
               "ou use url_for().",
    },
    {
        "id": "SG021", "sev": "HIGH", "ext": PY_EXT,
        "re": re.compile(r"(\bsend_file|(?<![\w.])open|os\.path\.join)\([^)]*"
                         r"request\.(args|form|values|view_args)\b"),
        "unless": re.compile(r"secure_filename\("),
        "msg": "Caminho de arquivo vindo do usuário (path traversal: lê qualquer arquivo do servidor)",
        "fix": "Use send_from_directory(PASTA, secure_filename(nome)) ou uma lista de arquivos "
               "permitidos.",
    },
    {
        "id": "SG031", "sev": "MEDIUM", "ext": PY_EXT | FRONT_EXT,
        "re": re.compile(r"""(createBucket|updateBucket)\([^)]*\bpublic\s*:\s*true"""
                         r"""|(create_bucket|update_bucket)\([^)]*['"]public['"]\s*:\s*True"""),
        "msg": "Bucket do Storage criado como público (qualquer pessoa com o link baixa os arquivos)",
        "fix": "Use public: false e gere links temporários com createSignedUrl(). Público só para "
               "arquivos feitos para todos verem (logo, fotos de produto).",
    },
    {
        "id": "SG032", "sev": "HIGH", "ext": FRONT_EXT | {".env"},
        "re": re.compile(r"\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_"
                         r"\w*?(SERVICE_ROLE|SERVICE_KEY|SECRET|PRIVATE|PASSWORD)\w*"),
        "segredo": True,
        "msg": "Chave secreta numa variável pública (NEXT_PUBLIC_/VITE_/REACT_APP_...): o build "
               "coloca o valor no JavaScript que vai pro navegador",
        "fix": "Tire o prefixo público: o segredo só pode ser lido no servidor (API route, "
               "server action, Edge Function). No navegador use só a chave anon.",
    },
    # --- front-end (JS/TS/React/Vue/Svelte/Angular) -------------------------- #
    {
        "id": "SG033", "sev": "MEDIUM", "ext": FRONT_EXT,
        # texto fixo ('' ou "<b>ok</b>") não é XSS; variável ou `${...}` é
        "re": re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:"
                         r"(?!" + _JS_SO_FIXO + r"\s*\})"
                         r"|\.(inner|outer)HTML\s*\+?=(?!=)"
                         r"(?!" + _JS_SO_FIXO + r"\s*([;,)}]|$))"
                         r"|\binsertAdjacentHTML\(\s*['\"]\w+['\"]\s*,"
                         r"(?!" + _JS_SO_FIXO + r"\s*\))"
                         r"|\bdocument\.write(ln)?\("
                         r"|\$\([^)]*\)\.html\((?!\s*[)'\"])"
                         r"|\bv-html\s*=|\{@html\s|\bset:html\s*="
                         r"|\bbypassSecurityTrust(Html|Script|Url|ResourceUrl|Style)\("),
        # {{ url_for('static', ...) }} do Jinja dentro da string tem aspas aninhadas:
        # sai antes de testar (o {{ __html: ... }} do React fica)
        "strip": _JINJA_EXPR_RE,
        # 'el.innerHTML =' com o valor na linha de baixo: junta as duas
        "continua": True,
        "unless": re.compile(r"(?i)DOMPurify|sanitize|purify|\bxss\("),
        "msg": "HTML montado com dado dinâmico e inserido na página sem limpar (risco de XSS)",
        "fix": "Mostre texto com textContent / {variavel} (o React e o Vue já escapam). Se "
               "precisar mesmo de HTML, limpe antes: DOMPurify.sanitize(html).",
    },
    {
        "id": "SG034", "sev": "HIGH", "ext": FRONT_EXT, "so_script": True,
        "re": re.compile(r"(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\("
                         r"|\bset(Timeout|Interval)\(\s*['\"`]"),
        "msg": "eval / new Function / setTimeout com texto no front-end (executa código "
               "montado como texto; se tiver dado do usuário, vira XSS)",
        "fix": "Para dados use JSON.parse(); no setTimeout passe uma função: "
               "setTimeout(() => fazer(), 1000).",
    },
    {
        "id": "SG035", "sev": "MEDIUM", "ext": FRONT_EXT,
        "re": re.compile(r"(?i)\b(local|session)Storage\s*\.\s*setItem\(\s*['\"`][\w.:-]*"
                         r"(token|jwt|senha|password|passwd|secret|api_?key|refresh)"
                         r"|\b(local|session)Storage\s*(\.\s*|\[\s*['\"`])[\w.:-]*"
                         r"(token|jwt|senha|password|secret|api_?key)[\w.:-]*['\"`]?\s*\]?\s*=(?!=)"),
        "msg": "Token/senha guardado no localStorage (qualquer XSS na página consegue ler e "
               "roubar a sessão)",
        "fix": "Prefira cookie HttpOnly + Secure + SameSite feito pelo servidor. Se usar o "
               "cliente do Supabase, deixe ele cuidar da sessão e nunca guarde senha.",
    },
    # --- back-end em JavaScript (Node/Express) e motores de template ---------- #
    {
        "id": "SG053", "sev": "HIGH", "ext": JS_EXT,
        # $where roda JavaScript dentro do Mongo: texto montado com dado vira injeção
        "re": re.compile(r"""\$where['"]?\s*:\s*(`[^`]*\$\{|(['"])(?:(?!\2).)*\2\s*\+)"""),
        "msg": "Filtro $where do Mongo montado com texto (NoSQL injection: o dado vira "
               "código executado no banco)",
        "fix": "Não use $where: troque por operadores normais ({ userId: id, stocks: { $gt: n } }) "
               "com valores convertidos (Number(x)).",
    },
    {
        "id": "SG054", "sev": "HIGH", "ext": PY_EXT | JS_EXT,
        "re": re.compile(r"""\bautoescape['"]?\s*[=:]\s*(False|false)\b"""),
        "msg": "Escape automático do template desligado (autoescape) — todo dado mostrado "
               "na página vira risco de XSS",
        "fix": "Deixe o autoescape ligado (é o padrão) e marque como seguro só o HTML que você "
               "mesmo gerou.",
    },
    {
        "id": "SG055", "sev": "HIGH", "ext": JS_EXT,
        "re": re.compile(r"""(?i)\b\w*(cookie|session|jwt|token|app|auth)_?secret\w*['"]?\s*[:=]\s*"""
                         r"""['"][^'"\s]{8,}['"]"""),
        "msg": "Segredo de sessão/cookie/JWT fixo no código JavaScript (permite forjar "
               "sessões e tokens)",
        "fix": "Leia de variável de ambiente: secret: process.env.SESSION_SECRET (e troque o "
               "valor que já foi publicado).",
    },
    {
        "id": "SG037", "sev": "MEDIUM", "ext": FRONT_EXT,
        "re": re.compile(r"\.postMessage\([^)]*,\s*['\"]\*['\"]"),
        "msg": "postMessage com destino '*' (qualquer site que abrir ou embutir sua página "
               "recebe a mensagem)",
        "fix": "Diga o site de destino: janela.postMessage(dados, 'https://seu-dominio.com').",
    },
    {
        "id": "SG039", "sev": "MEDIUM", "ext": FRONT_EXT,
        "re": re.compile(r"(\blocation(\.href)?\s*=(?!=)|\blocation\.(assign|replace)\("
                         r"|\bwindow\.open\(|\brouter\.(push|replace)\(|\bnavigate\()"
                         r"[^;]*?(\bURLSearchParams\b|\bsearchParams\b|\blocation\.(search|hash)\b"
                         r"|\.get\(\s*['\"](next|redirect\w*|return\w*|url|callback\w*|dest\w*"
                         r"|goto|continue|to)['\"]"
                         r"|\b(query|params)\.(next|redirect\w*|return\w*|url|callback\w*|dest\w*"
                         r"|goto|continue|to)\b)"),
        "unless": re.compile(r"\b(const|let|var)\s+location\b"),
        "msg": "Redireciona para endereço que veio da URL (?next=, ?redirect=): open redirect, "
               "usado em phishing",
        "fix": "Só aceite caminhos internos: confira que começa com '/' e não com '//' "
               "(ou compare com uma lista de destinos permitidos).",
    },
    {
        "id": "SG040", "sev": "LOW", "ext": FRONT_EXT,
        "re": re.compile(r"\b(fetch|axios(\.\w+)?|\$\.(get|post|ajax|getJSON)"
                         r"|new\s+(WebSocket|EventSource))\(\s*['\"`](http|ws)://"
                         r"(?!localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\."
                         r"|[\w.-]+\.(local|localhost|test)[:/'\"`])"),
        "msg": "Requisição sem criptografia (http:// ou ws://) a partir do front-end",
        "fix": "Use https:// e wss://. O navegador bloqueia http:// em página https, e na rede "
               "o conteúdo pode ser lido ou trocado.",
    },
    {
        "id": "SG041", "sev": "LOW", "ext": JS_EXT,
        "arquivo": re.compile(r"^(next|vite)\.config\.\w+$"),
        "re": re.compile(r"\bproductionBrowserSourceMaps\s*:\s*true|\bsourcemap\s*:\s*true"),
        "msg": "Source maps públicos no build de produção (qualquer um vê o código-fonte "
               "original do front-end)",
        "fix": "Desligue (false) ou use sourcemap: 'hidden' e mande os .map só para o "
               "serviço de erros (Sentry etc.).",
    },
    {
        "id": "SG022", "sev": "MEDIUM", "ext": PY_EXT,
        "re": re.compile(r"\.save\([^)]*\.filename\b"),
        "unless": re.compile(r"secure_filename\("),
        "msg": "Upload salvo com o nome enviado pelo usuário (sem secure_filename)",
        "fix": "from werkzeug.utils import secure_filename; "
               "arquivo.save(os.path.join(PASTA, secure_filename(arquivo.filename))).",
    },
]

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+")
ROUTE_RE = re.compile(r"""^\s*@\w+\.(route|get|post|put|delete|patch)\(\s*['"]([^'"]*)['"]""")
AUTH_HINT_RE = re.compile(r"(?i)login|auth|require|admin_only|permission|jwt|token")

RULE_INFO = {r["id"]: (r["sev"], r["msg"]) for r in LINE_RULES}
RULE_FIX = {r["id"]: r["fix"] for r in LINE_RULES}
RULE_INFO.update({
    "SG013": ("CRITICAL", "Chave service_role do Supabase dentro do front-end"),
    "SG014": ("HIGH", ".env existe mas não está no .gitignore"),
    "SG015": ("MEDIUM", "Rota de admin sem decorator de login aparente"),
    "SG023": ("HIGH", "Tabela do Supabase sem RLS (row level security) ligado"),
    "SG024": ("HIGH", "RLS desligado numa tabela (disable row level security)"),
    "SG025": ("HIGH", "Policy do RLS aberta para todos (using (true))"),
    "SG026": ("MEDIUM", "Função SECURITY DEFINER sem search_path fixo"),
    "SG027": ("MEDIUM", "GRANT de escrita para anon/public"),
    "SG028": ("MEDIUM", "Rotas POST com login por sessão e sem proteção CSRF"),
    "SG029": ("MEDIUM", "Rota de login sem limite de tentativas"),
    "SG030": ("LOW", "App Flask sem cabeçalhos de segurança (CSP / X-Frame-Options)"),
    "SG036": ("MEDIUM", "Recebe postMessage sem conferir de qual site veio (event.origin)"),
    "SG038": ("MEDIUM", "Script de CDN sem integrity (SRI)"),
    "SG042": ("MEDIUM", "Container roda como root (Dockerfile sem USER)"),
    "SG043": ("HIGH", "Segredo fixo no Dockerfile (ENV/ARG) ou no docker-compose"),
    "SG044": ("MEDIUM", "Baixa script da internet e executa direto (curl | sh)"),
    "SG045": ("LOW", "Imagem base do Dockerfile sem versão fixa (:latest)"),
    "SG046": ("HIGH", "Container com acesso ao hospedeiro (privileged, docker.sock, host)"),
    "SG047": ("HIGH", "GitHub Actions: pull_request_target com checkout do código da PR"),
    "SG048": ("HIGH", "GitHub Actions: texto de PR/issue dentro de run: (injeção de comando)"),
    "SG049": ("MEDIUM", "GitHub Actions: action de terceiro sem hash de commit"),
    "SG050": ("MEDIUM", "GitHub Actions: permissions: write-all"),
    "SG051": ("HIGH", "Supabase ao vivo: visitante (chave anon) lê a tabela (CRITICAL se tem dado sensível)"),
    "SG052": ("MEDIUM", "Supabase ao vivo: visitante (chave anon) lista os arquivos do bucket"),
    "SG056": ("HIGH", "View do Supabase sem security_invoker (passa por cima do RLS)"),
    "SG057": ("HIGH", "Policy do RLS baseada em user_metadata (o usuário edita)"),
    "SG058": ("MEDIUM", "View materializada do Supabase aberta para a chave anon (não tem RLS)"),
})

# Classificação padrão de cada regra própria: CWE (MITRE) e OWASP Top 10 2021.
# Os nomes das categorias ficam em inglês, como no próprio OWASP.
OWASP_2021 = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}
RULE_CWE: dict[str, tuple[str, str]] = {
    "SG001": ("CWE-489", "A05:2021"),   # debug ativo
    "SG002": ("CWE-798", "A07:2021"),   # credencial fixa no código
    "SG003": ("CWE-798", "A07:2021"),
    "SG004": ("CWE-89", "A03:2021"),    # SQL injection
    "SG005": ("CWE-1336", "A03:2021"),  # template injection
    "SG006": ("CWE-1336", "A03:2021"),
    "SG007": ("CWE-942", "A05:2021"),   # CORS permissivo
    "SG008": ("CWE-614", "A05:2021"),   # cookie sem Secure
    "SG009": ("CWE-295", "A07:2021"),   # certificado não validado
    "SG010": ("CWE-79", "A03:2021"),    # XSS
    "SG011": ("CWE-798", "A07:2021"),
    "SG012": ("CWE-200", "A01:2021"),   # exposição de informação sensível
    "SG013": ("CWE-798", "A07:2021"),
    "SG014": ("CWE-538", "A01:2021"),   # segredo em arquivo que pode ser publicado
    "SG015": ("CWE-306", "A07:2021"),   # função crítica sem autenticação
    "SG016": ("CWE-78", "A03:2021"),    # command injection
    "SG017": ("CWE-95", "A03:2021"),    # eval injection
    "SG018": ("CWE-502", "A08:2021"),   # desserialização insegura
    "SG019": ("CWE-347", "A02:2021"),   # assinatura não verificada
    "SG020": ("CWE-601", "A01:2021"),   # open redirect
    "SG021": ("CWE-22", "A01:2021"),    # path traversal
    "SG022": ("CWE-22", "A01:2021"),
    "SG023": ("CWE-862", "A01:2021"),   # falta de autorização
    "SG024": ("CWE-862", "A01:2021"),
    "SG025": ("CWE-285", "A01:2021"),   # autorização incorreta
    "SG026": ("CWE-426", "A08:2021"),   # search path não confiável
    "SG027": ("CWE-732", "A01:2021"),   # permissão incorreta
    "SG028": ("CWE-352", "A01:2021"),   # CSRF
    "SG029": ("CWE-307", "A07:2021"),   # tentativas de login sem limite
    "SG030": ("CWE-1021", "A04:2021"),  # clickjacking / cabeçalhos
    "SG031": ("CWE-732", "A01:2021"),
    "SG032": ("CWE-798", "A07:2021"),
    "SG033": ("CWE-79", "A03:2021"),
    "SG034": ("CWE-95", "A03:2021"),
    "SG035": ("CWE-922", "A04:2021"),   # armazenamento inseguro
    "SG036": ("CWE-346", "A08:2021"),   # origem não validada
    "SG037": ("CWE-201", "A01:2021"),   # dado sensível enviado a qualquer origem
    "SG038": ("CWE-353", "A08:2021"),   # sem verificação de integridade
    "SG039": ("CWE-601", "A01:2021"),
    "SG040": ("CWE-319", "A02:2021"),   # transmissão sem criptografia
    "SG041": ("CWE-540", "A01:2021"),   # código-fonte exposto
    "SG042": ("CWE-250", "A05:2021"),   # privilégio desnecessário
    "SG043": ("CWE-798", "A07:2021"),
    "SG044": ("CWE-494", "A08:2021"),   # código baixado sem verificar
    "SG045": ("CWE-1357", "A06:2021"),  # componente sem versão confiável
    "SG046": ("CWE-250", "A05:2021"),
    "SG047": ("CWE-829", "A08:2021"),   # código de fora com privilégio
    "SG048": ("CWE-78", "A03:2021"),
    "SG049": ("CWE-829", "A08:2021"),
    "SG050": ("CWE-250", "A05:2021"),
    "SG051": ("CWE-862", "A01:2021"),
    "SG052": ("CWE-862", "A01:2021"),
    "SG053": ("CWE-943", "A03:2021"),   # NoSQL injection
    "SG054": ("CWE-79", "A03:2021"),
    "SG055": ("CWE-798", "A07:2021"),
    "SG056": ("CWE-863", "A01:2021"),   # autorização incorreta: view ignora o RLS
    "SG057": ("CWE-863", "A01:2021"),
    "SG058": ("CWE-863", "A01:2021"),
}
# OWASP para quem só traz a CWE (regras de fluxo, bandit, semgrep)
CWE_OWASP = {cwe: owasp for cwe, owasp in RULE_CWE.values()}
CWE_OWASP.update({"CWE-918": "A10:2021", "CWE-1395": "A06:2021"})

# Ouvinte de mensagens entre janelas (iframe/popup). 'self.addEventListener' é de Worker.
MSG_LISTENER_RE = re.compile(r"(?<![\w.$])(window\.)?addEventListener\(\s*['\"]message['\"]"
                             r"|\bwindow\.onmessage\s*=")
SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']?((?:https?:)?//([^/\"'\s>]+)"
                           r"[^\"'\s>]*)[^>]*>", re.I | re.S)
# Serviços que mudam o arquivo sozinhos e não aceitam integrity (documentado por eles)
SRI_SEM_SUPORTE = re.compile(
    r"(^|\.)(googletagmanager\.com|google-analytics\.com|google\.com|gstatic\.com"
    r"|googleapis\.com|js\.stripe\.com|challenges\.cloudflare\.com|cloudflareinsights\.com"
    r"|connect\.facebook\.net|hcaptcha\.com|recaptcha\.net|youtube\.com|clarity\.ms"
    r"|plausible\.io|vercel-scripts\.com|sdk\.mercadopago\.com|paypal\.com|hotjar\.com)$", re.I)


def _check_front_file(texto: str, rel: str, ext: str) -> list[Finding]:
    """Regras de front-end que olham o arquivo todo (não cabem numa linha)."""
    achados: list[Finding] = []
    if ext in FRONT_EXT and "SG036" not in _CUSTOM_DISABLED:
        # quem confere event.origin em algum lugar do arquivo está se protegendo
        worker = re.search(r"\bself\.postMessage\(|\bimportScripts\(", texto)
        if not worker and not re.search(r"\.origin\b", texto):
            for n, linha in enumerate(texto.splitlines(), 1):
                if MSG_LISTENER_RE.search(linha) and not _is_comment(linha, ext):
                    achados.append(Finding(
                        tool="custom", severity="MEDIUM", rule="SG036",
                        message="Recebe postMessage sem conferir de qual site veio "
                                "(qualquer site que abrir sua página pode mandar comandos)",
                        file=rel, line=n,
                        fix="No começo do ouvinte: if (event.origin !== "
                            "'https://site-confiavel.com') return;",
                    ))
    if ext in FRONT_EXT | TEMPLATE_EXT and "SG038" not in _CUSTOM_DISABLED:
        # comentário HTML vira linhas em branco (mantém a contagem de linhas)
        sem_coment = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group().count("\n"), texto,
                            flags=re.S)
        for m in SCRIPT_TAG_RE.finditer(sem_coment):
            tag, url, host = m.group(0), m.group(1), m.group(2).split(":")[0]
            if re.search(r"\bintegrity\s*=", tag, re.I) or SRI_SEM_SUPORTE.search(host):
                continue
            achados.append(Finding(
                tool="custom", severity="MEDIUM", rule="SG038",
                message=M("Script de CDN sem integrity (SRI): {url} (se o CDN for "
                          "invadido, o script falso roda no seu site)", url=url[:80]),
                file=rel, line=sem_coment.count("\n", 0, m.start()) + 1,
                fix="Fixe a versão na URL e adicione integrity=\"sha384-...\" "
                    "crossorigin=\"anonymous\" (o hash está no site do CDN, ex.: srihash.org), "
                    "ou sirva o arquivo do seu próprio servidor.",
            ))
    return achados


# --- Infraestrutura: Dockerfile, docker-compose e GitHub Actions ------------- #
def _tipo_infra(rel: str, nome: str) -> str:
    n = nome.lower()
    if n in ("dockerfile", "containerfile") or n.startswith("dockerfile.") or n.endswith(
            ".dockerfile"):
        return "docker"
    if re.fullmatch(r"(docker-)?compose[\w.-]*\.ya?ml", n):
        return "compose"
    if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", _posix(rel)):
        return "workflow"
    return ""


SEGREDO_NOME = r"\w*(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY)\w*"
CURL_PIPE_SH_RE = re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
# Contextos do GitHub que quem abre a PR/issue controla (título, corpo, nome do branch...)
GHA_NAO_CONFIAVEL_RE = re.compile(
    r"\$\{\{[^}]*\bgithub\.(head_ref|event\.(issue|pull_request|comment|review|review_comment"
    r"|discussion|discussion_comment|head_commit|commits|workflow_run|pages)\b[^}]*"
    r"(title|body|message|name|ref|label|email|branch))")


def _achado(regra: str, sev: str, msg: str, rel: str, n: int, fix: str) -> Finding:
    return Finding(tool="custom", severity=sev, rule=regra, message=msg, file=rel, line=n,
                   fix=fix)


def _docker_instrucoes(texto: str) -> list[tuple[int, str, str]]:
    """(linha, INSTRUÇÃO, argumentos), juntando linhas que terminam com \\."""
    saida: list[tuple[int, str, str]] = []
    atual, inicio = "", 0
    for n, linha in enumerate(texto.splitlines(), 1):
        s = linha.strip()
        if not atual and (not s or s.startswith("#")):
            continue
        if not atual:
            inicio = n
        if s.endswith("\\"):
            atual += s[:-1] + " "
            continue
        atual += s
        partes = atual.split(None, 1)
        saida.append((inicio, partes[0].upper(), partes[1] if len(partes) > 1 else ""))
        atual = ""
    return saida


def _check_dockerfile(texto: str, rel: str) -> list[Finding]:
    achados: list[Finding] = []
    estagios: set[str] = set()
    ultimo_from, usuario = 0, ""
    for n, instr, args in _docker_instrucoes(texto):
        if instr == "FROM":
            ultimo_from, usuario = n, ""
            m = re.match(r"(--\S+\s+)*(\S+)(\s+as\s+(\S+))?", args, re.I)
            imagem = m.group(2) if m else ""
            if m and m.group(4):
                estagios.add(m.group(4).lower())
            sem_tag = ":" not in imagem.rsplit("/", 1)[-1] and "@" not in imagem
            if (imagem.lower() not in estagios | {"scratch"} and "$" not in imagem
                    and (sem_tag or imagem.endswith(":latest"))
                    and "SG045" not in _CUSTOM_DISABLED):
                achados.append(_achado(
                    "SG045", "LOW", M("Imagem base sem versão fixa ({imagem}): cada build pode "
                                      "trazer uma imagem diferente", imagem=imagem), rel, n,
                    "Fixe a versão: FROM python:3.12-slim (ou pelo digest @sha256:...)."))
        elif instr == "USER":
            usuario = args.split()[0] if args.split() else ""
        elif instr in ("ENV", "ARG") and "SG043" not in _CUSTOM_DISABLED:
            m = re.search(r"(?i)\b(" + SEGREDO_NOME + r")\s*[= ]\s*(?![\"']?\$)(?!(\"\"|'')(\s|$))\S",
                          args)
            if m:
                achados.append(_achado(
                    "SG043", "HIGH", M("Segredo fixo no Dockerfile ({instr} {nome}): fica "
                                       "gravado na imagem e qualquer um com a imagem lê",
                                       instr=instr, nome=m.group(1)), rel, n,
                    "Passe na hora de rodar (docker run -e / secrets do serviço) ou no build "
                    "com RUN --mount=type=secret."))
        elif instr == "RUN" and CURL_PIPE_SH_RE.search(args) and "SG044" not in _CUSTOM_DISABLED:
            achados.append(_achado(
                "SG044", "MEDIUM", "Baixa um script da internet e executa direto (curl | sh)",
                rel, n, "Baixe o arquivo, confira o hash (sha256sum -c) e só depois execute; "
                "ou use o pacote oficial da distribuição."))
    if (ultimo_from and usuario.split(":")[0] in ("", "root", "0")
            and "SG042" not in _CUSTOM_DISABLED
            and not re.search(r"nonroot", texto, re.I)):
        achados.append(_achado(
            "SG042", "MEDIUM", "Container roda como root (falta USER no Dockerfile): uma falha no "
            "app vira controle total do container", rel, ultimo_from,
            "Crie um usuário e troque: RUN useradd -m app  e depois  USER app."))
    return achados


def _check_compose(texto: str, rel: str) -> list[Finding]:
    achados: list[Finding] = []
    perigosos = re.compile(r"^\s*privileged:\s*true\b|/var/run/docker\.sock"
                           r"|^\s*(network_mode|pid):\s*[\"']?host\b"
                           r"|^\s*-\s*[\"']?(SYS_ADMIN|ALL)[\"']?\s*$", re.I)
    segredo = re.compile(r"(?i)^\s*-?\s*[\"']?(" + SEGREDO_NOME + r")[\"']?\s*[:=]\s*"
                         r"(?![\"']?\$\{?)[\"']?[^\s\"'#]")
    for n, linha in enumerate(texto.splitlines(), 1):
        if linha.lstrip().startswith("#"):
            continue
        if perigosos.search(linha) and "SG046" not in _CUSTOM_DISABLED:
            achados.append(_achado(
                "SG046", "HIGH", "Container com acesso ao computador hospedeiro (privileged, "
                "docker.sock, rede/pid do host ou SYS_ADMIN): fugir do container fica fácil",
                rel, n, "Tire essa opção; se precisar de uma permissão, dê só a capability "
                "específica (cap_add: [NET_BIND_SERVICE])."))
        m = segredo.search(linha)
        if m and "SG043" not in _CUSTOM_DISABLED:
            achados.append(_achado(
                "SG043", "MEDIUM", M("Senha/segredo fixo no docker-compose ({nome})",
                                     nome=m.group(1)),
                rel, n, "Use variável: SENHA: ${SENHA} e deixe o valor no .env (fora do git)."))
    return achados


def _check_workflow(texto: str, rel: str) -> list[Finding]:
    achados: list[Finding] = []
    linhas = texto.splitlines()
    prt = next((n for n, x in enumerate(linhas, 1)
                if re.search(r"^\s*-?\s*pull_request_target\b", x)), 0)
    if prt and "SG047" not in _CUSTOM_DISABLED and re.search(
            r"ref:\s*\$\{\{\s*github\.(event\.pull_request\.head\.(sha|ref)|head_ref)", texto):
        achados.append(_achado(
            "SG047", "HIGH", "pull_request_target + checkout do código da PR: o código de "
            "qualquer pessoa roda com os segredos e permissão de escrita do repositório",
            rel, prt, "Use o evento pull_request (sem segredos) ou não faça checkout do "
            "código da PR nesse workflow."))
    bloco = -1  # indentação da chave run:/script: de um bloco | ou >
    for n, linha in enumerate(linhas, 1):
        s = linha.strip()
        indent = len(linha) - len(linha.lstrip())
        if bloco >= 0 and s and indent <= bloco:
            bloco = -1
        m = re.match(r"^(\s*)(-\s+)?(run|script):\s*(.*)$", linha)
        dentro = bloco >= 0
        if m:
            bloco = len(m.group(1)) + len(m.group(2) or "") if m.group(4)[:1] in ("|", ">") else -1
            dentro = True
        if dentro and GHA_NAO_CONFIAVEL_RE.search(linha) and "SG048" not in _CUSTOM_DISABLED:
            achados.append(_achado(
                "SG048", "HIGH", "Texto que vem de PR/issue (título, corpo, branch) dentro de "
                "run: (injeção de comando no GitHub Actions)", rel, n,
                "Passe por variável de ambiente: env: TITULO: ${{ github.event.issue.title }} "
                "e use \"$TITULO\" no script."))
        u = re.search(r"\buses:\s*[\"']?([\w.-]+)/([^@\s\"']+)@([^\s\"'#]+)", linha)
        if (u and u.group(1).lower() not in ("actions", "github")
                and not re.fullmatch(r"[0-9a-f]{40}", u.group(3))
                and not s.startswith("#") and "SG049" not in _CUSTOM_DISABLED):
            achados.append(_achado(
                "SG049", "MEDIUM", M("Action de terceiro presa por etiqueta, não por commit "
                                     "({acao}): se a conta do autor for invadida, a etiqueta "
                                     "passa a apontar para código malicioso",
                                     acao=f"{u.group(1)}/{u.group(2)}@{u.group(3)}"), rel, n,
                "Use o hash do commit: uses: dono/action@<sha de 40 letras>  # v1.2.3 "
                "(o Dependabot atualiza)."))
        if (re.search(r"^\s*permissions:\s*write-all\b", linha)
                and "SG050" not in _CUSTOM_DISABLED):
            achados.append(_achado(
                "SG050", "MEDIUM", "Workflow com permissions: write-all (o token pode alterar "
                "tudo no repositório)", rel, n,
                "Dê só o necessário: permissions: { contents: read } e libere o resto por job."))
        if CURL_PIPE_SH_RE.search(linha) and dentro and "SG044" not in _CUSTOM_DISABLED:
            achados.append(_achado(
                "SG044", "MEDIUM", "Baixa um script da internet e executa direto (curl | sh)",
                rel, n, "Baixe o arquivo, confira o hash (sha256sum -c) e só depois execute."))
    return achados


def _check_infra(tipo: str, texto: str, rel: str) -> list[Finding]:
    if tipo == "docker":
        return _check_dockerfile(texto, rel)
    if tipo == "compose":
        return _check_compose(texto, rel)
    if tipo == "workflow":
        return _check_workflow(texto, rel)
    return []


def _jwt_role(token: str) -> str:
    """Lê o campo 'role' de um JWT (sem validar assinatura)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return str(data.get("role", ""))
    except Exception:  # noqa: BLE001
        return ""


def _is_comment(line: str, ext: str) -> bool:
    s = line.lstrip()
    if ext in PY_EXT:
        return s.startswith("#")
    if ext in JS_EXT:
        return s.startswith("//") or s.startswith("*") or s.startswith("/*")
    if ext in SQL_EXT:
        return s.startswith("--")
    return False


def _proxima_linha_de_codigo(lines: list[str], n: int, ext: str) -> str:
    """A primeira linha não vazia depois da linha n (a partir de 1), sem comentário."""
    for linha in lines[n:n + 3]:
        if linha.strip():
            return "" if _is_comment(linha, ext) else linha.strip()
    return ""


def _junta_expressao(alvo: str, lines: list[str], n: int, ext: str, strip) -> str:
    """Junta as linhas seguintes que começam com ?, : ou + (ternário ou soma quebrados)."""
    for linha in lines[n:n + 6]:
        parte = linha.strip()
        if parte and alvo.endswith(parte):
            continue  # já entrou como "próxima linha"
        if not parte.startswith(("?", ":", "+")) or _is_comment(linha, ext):
            break
        alvo = alvo.rstrip() + " " + (strip.sub("", parte) if strip else parte)
    return alvo


def _py_sem_comentarios(texto: str) -> list[str]:
    """
    As linhas do .py com docstrings apagadas e o '# comentário' do fim da linha
    cortado (mesmo número de linhas). Strings de verdade (SQL montado, por
    exemplo) continuam. Código que o Python não entende volta como está.
    """
    linhas = texto.splitlines()
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(texto).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return linhas
    saida = list(linhas)
    inicio_de_linha = {tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT}
    anterior = tokenize.NEWLINE
    for i, t in enumerate(toks):
        if t.type == tokenize.COMMENT:
            r, c = t.start
            if r <= len(saida):
                saida[r - 1] = saida[r - 1][:c].rstrip()
            continue
        if t.type == tokenize.NL:
            continue
        if t.type == tokenize.STRING and anterior in inicio_de_linha:
            seguinte = next((x for x in toks[i + 1:]
                             if x.type not in (tokenize.COMMENT, tokenize.NL)), None)
            if seguinte is None or seguinte.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                for r in range(t.start[0], min(t.end[0], len(saida)) + 1):
                    saida[r - 1] = ""  # docstring / texto solto
        anterior = t.type
    return saida


_PASTAS_DE_TERCEIROS = {"vendor", "vendors", "third_party", "third-party", "bower_components",
                        "jspm_packages", "web_modules"}
_LIB_CONHECIDA = re.compile(
    r"(?i)^(jquery|bootstrap|materialize|raphael|angular|react(-dom)?|vue|lodash|underscore|"
    r"moment|d3|chart|popper|backbone|knockout|handlebars|mustache|highcharts|modernizr|"
    r"require|zepto|prototype|mootools|dojo|ckeditor|tinymce|codemirror|swagger-ui\w*|"
    r"socket\.io|semantic|foundation|uikit|alpine|htmx|showdown|marked|prism|highlight)"
    r"([-.][\w.-]*)?\.js$")


_ATRIBUTO_ON_RE = re.compile(r"(?i)\son[a-z]+\s*=\s*['\"]|\bhref\s*=\s*['\"]\s*javascript:")


def _linhas_de_script(texto: str) -> set[int]:
    """Linhas (a partir de 1) que ficam dentro de <script>...</script> num HTML."""
    linhas: set[int] = set()
    for m in re.finditer(r"(?is)<script\b[^>]*>(.*?)(</script\s*>|$)", texto):
        inicio = texto.count("\n", 0, m.start(1)) + 1
        fim = inicio + m.group(1).count("\n")
        linhas.update(range(inicio, fim + 1))
    return linhas


def _eh_biblioteca(rel: str, nome: str, lines: list[str]) -> bool:
    """
    Biblioteca de terceiros copiada para o projeto (jquery.js, vendor/, bundle
    minificado). O código dela não é do app: aqui só vale procurar segredo vazado.
    """
    nome_l = nome.lower()
    if ".min." in nome_l or nome_l.endswith(("-min.js", ".bundle.js")):
        return True
    if Path(nome_l).suffix not in JS_EXT:
        return False
    if any(d.lower() in _PASTAS_DE_TERCEIROS for d in _posix(rel).split("/")[:-1]):
        return True
    if _LIB_CONHECIDA.match(nome_l):
        return True
    cabeca = "\n".join(lines[:5])
    if re.match(r"\s*/\*!", cabeca) and re.search(r"(?i)\bv?\d+\.\d+|licen[sc]e|copyright", cabeca):
        return True  # banner de licença /*! Lib v1.2 */ das bibliotecas publicadas
    # minificado sem .min no nome: linhas gigantes (código escrito à mão fica perto de 40)
    if not lines:
        return False
    longas = sum(1 for linha in lines if len(linha) > 1000)
    media = sum(map(len, lines)) / len(lines)
    return (longas > 0 and longas * 20 >= len(lines)) or (len(lines) >= 5 and media > 200)


def _eh_arquivo_de_teste(rel: str) -> bool:
    partes = _posix(rel).split("/")
    nome = partes[-1]
    return (any(p in ("tests", "test", "__tests__", "spec") for p in partes[:-1])
            or nome.startswith("test_") or re.search(r"_test\.py$|\.(test|spec)\.[jt]sx?$", nome)
            is not None)


_PASTAS_DE_EXEMPLO = {"examples", "example", "samples", "sample", "demo", "demos",
                      "tutorial", "tutorials"}


def _eh_codigo_de_exemplo(rel: str) -> bool:
    """Arquivo dentro de examples/, samples/, demo/, tutorial/... (em qualquer nível)."""
    return any(p.lower() in _PASTAS_DE_EXEMPLO for p in _posix(rel).split("/")[:-1])


# Chave de serviço vazada continua grave até em arquivo de teste. A SECRET_KEY
# do Flask (SG002) não: num teste ela é um valor qualquer só para o teste rodar.
_REGRAS_DE_SEGREDO = {"SG003", "SG011", "SG013", "SG014", "SG032", "SG043"}


def _eh_env(nome: str) -> bool:
    return nome == ".env" or nome.startswith(".env.")


def _eh_virtualenv(pasta: Path) -> bool:
    return ((pasta / "pyvenv.cfg").is_file() or (pasta / "bin" / "activate").is_file()
            or (pasta / "Scripts" / "activate").is_file())


# "env" costuma ser um virtualenv, mas também é nome comum de pasta de config
# (config/env/production.js): só pula quando é mesmo um virtualenv
_PULA_SE_FOR_VENV = {"env"}


def _pula_pasta(pai: str, nome: str, pular: set[str]) -> bool:
    if nome not in pular:
        return False
    return nome not in _PULA_SE_FOR_VENV or _eh_virtualenv(Path(pai) / nome)


def _iter_project_files(root: str, excludes: list[str]):
    pular = set(DEFAULT_EXCLUDES) | set(excludes)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not _pula_pasta(dirpath, d, pular)]
        for nome in filenames:
            if nome.startswith("security_gate"):
                continue  # não escaneia o próprio gate (ele contém os padrões)
            p = Path(dirpath) / nome
            if (p.suffix.lower() not in TEXT_EXT and not _eh_env(nome)
                    and _tipo_infra(nome, nome) != "docker"):
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield p


def _iter_changed_files(ctx: ScanContext):
    pular = set(DEFAULT_EXCLUDES) | set(ctx.excludes)
    for rel in ctx.changed or []:
        p = Path(ctx.root) / rel
        pastas = _posix(rel).split("/")[:-1]
        em_pasta_pulada = any(_pula_pasta(str(Path(ctx.root, *pastas[:i])), d, pular)
                              for i, d in enumerate(pastas))
        if ((p.suffix.lower() not in TEXT_EXT and not _eh_env(p.name)
             and _tipo_infra(rel, p.name) != "docker")
                or p.name.startswith("security_gate")
                or em_pasta_pulada or _in_excluded(rel, list(pular - _PULA_SE_FOR_VENV))
                or not p.is_file()):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield p


def _rel(p: Path, root: str) -> str:
    try:
        return _posix(str(p.relative_to(root)))
    except ValueError:
        return str(p)


def _check_admin_routes(lines: list[str], rel: str) -> list[Finding]:
    """Rota com 'admin' no caminho sem decorator de login acima do def."""
    achados = []
    i = 0
    while i < len(lines):
        m = ROUTE_RE.match(lines[i])
        if m:
            inicio = i
            bloco = []
            while i < len(lines) and not lines[i].lstrip().startswith(("def ", "async def ")):
                bloco.append(lines[i])
                i += 1
            rotas = [ROUTE_RE.match(b) for b in bloco]
            tem_admin = any(r and "admin" in r.group(2).lower() for r in rotas)
            decorators = [b for b in bloco if b.lstrip().startswith("@") and not ROUTE_RE.match(b)]
            if tem_admin and not any(AUTH_HINT_RE.search(d) for d in decorators):
                achados.append(Finding(
                    tool="custom", severity="MEDIUM", rule="SG015",
                    message="Rota de admin sem decorator de login aparente",
                    file=rel, line=inicio + 1,
                    fix="Proteja com @login_required (ou seu decorator de admin) "
                        "logo abaixo do @app.route.",
                ))
        i += 1
    return achados


RUN_CALL_RE = re.compile(r"\.run\(")
DEBUG_TRUE_RE = re.compile(r"\bdebug\s*=\s*True\b")
SQL_HINT_RE = re.compile(r"(?i)\b(select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from)\b")
SQL_ASSIGN_RE = re.compile(
    r"""^\s*(\w+)\s*(\+?=)\s*(f['"]|['"][^'"]*['"]\s*(%|\+|\.format)|.*\+\s*\w)""")
PLAIN_ASSIGN_RE = re.compile(r"^\s*(\w+)\s*=[^=]")
MAX_CALL_LINES = 20


def _check_multiline_run(lines: list[str], rel: str) -> list[Finding]:
    """SG001 em chamada quebrada em várias linhas: app.run(\\n  debug=True,\\n)."""
    achados = []
    for i, linha in enumerate(lines):
        m = RUN_CALL_RE.search(linha)
        if not m or linha.lstrip().startswith("#"):
            continue
        resto = linha[m.end():]
        profundidade = 1 + resto.count("(") - resto.count(")")
        if profundidade <= 0:
            continue  # chamada fecha na mesma linha: a regra de linha já cuida
        for j in range(i + 1, min(i + 1 + MAX_CALL_LINES, len(lines))):
            prox = lines[j]
            if prox.lstrip().startswith("#"):
                continue
            codigo = prox.split("#", 1)[0]
            if DEBUG_TRUE_RE.search(codigo):
                achados.append(Finding(
                    tool="custom", severity="HIGH", rule="SG001",
                    message=RULE_INFO["SG001"][1], file=rel, line=i + 1,
                    fix=RULE_FIX["SG001"],
                ))
                break
            profundidade += codigo.count("(") - codigo.count(")")
            if profundidade <= 0:
                break
    return achados


def _check_indirect_sql(lines: list[str], rel: str) -> list[Finding]:
    """SG004 quando o SQL é montado numa variável e só depois vai pro execute()."""
    achados = []
    suspeitas: dict[str, int] = {}  # variável -> linha onde o SQL foi montado
    com_sql: set[str] = set()        # variáveis que guardam SQL (mesmo constante)
    acusados: set[tuple[str, int]] = set()
    for n, linha in enumerate(lines, 1):
        if linha.lstrip().startswith("#"):
            continue
        m = SQL_ASSIGN_RE.match(linha)
        montado = bool(m) and (
            ("{" in linha) if m.group(3).startswith(("f'", 'f"')) else True)
        if montado and (SQL_HINT_RE.search(linha) or m.group(1) in com_sql | suspeitas.keys()):
            if m.group(2) == "=":
                suspeitas[m.group(1)] = n            # montagem nova
            else:
                suspeitas.setdefault(m.group(1), n)  # += continua a mesma montagem
            com_sql.add(m.group(1))
            continue
        simples = PLAIN_ASSIGN_RE.match(linha)
        if simples:
            var = simples.group(1)
            suspeitas.pop(var, None)  # reatribuída com algo seguro
            if SQL_HINT_RE.search(linha):
                com_sql.add(var)
            else:
                com_sql.discard(var)
            continue
        for var, origem in suspeitas.items():
            if (var, origem) in acusados:
                continue  # mesma montagem usada de novo: um achado basta
            if re.search(r"\.execute(many)?\(\s*" + re.escape(var) + r"\s*[,)]", linha):
                achados.append(Finding(
                    tool="custom", severity="HIGH", rule="SG004",
                    message=f"{RULE_INFO['SG004'][1]} — montado na linha {origem}",
                    file=rel, line=n, fix=RULE_FIX["SG004"],
                ))
                acusados.add((var, origem))
    return achados


def _check_gitignore(root: str) -> list[Finding]:
    raiz = Path(root)
    if not (raiz / ".env").exists():
        return []
    gi = raiz / ".gitignore"
    padroes = []
    if gi.exists():
        padroes = [linha_gi.strip() for linha_gi in gi.read_text(encoding="utf-8", errors="ignore").splitlines()]
    cobre = any(p in (".env", "*.env", ".env*", "/.env", ".env.*", "**/.env") for p in padroes)
    if cobre:
        return []
    return [Finding(
        tool="custom", severity="HIGH", rule="SG014",
        message=".env existe mas não está no .gitignore (senhas podem ir pro GitHub)",
        file=".gitignore" if gi.exists() else "(falta .gitignore)",
        fix="Adicione a linha .env no arquivo .gitignore.",
    )]


# --------------------------------------------------------------------------- #
# SQL do Supabase: RLS, policies, funções e permissões (SG023–SG027)
# --------------------------------------------------------------------------- #
_SQL_NOME = r'((?:"[^"]+"|[\w]+)\.)?("[^"]+"|[\w]+)'
SQL_CREATE_TABLE_RE = re.compile(
    r"^create\s+(?:(?:global\s+|local\s+)?(temp|temporary)\s+|unlogged\s+)?table\s+"
    r"(?:if\s+not\s+exists\s+)?" + _SQL_NOME)
SQL_ALTER_TABLE_RE = re.compile(
    r"^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + _SQL_NOME)
SQL_POLICY_RE = re.compile(
    r"^create\s+policy\s+(?:\"[^\"]+\"|[\w]+)\s+on\s+" + _SQL_NOME + r"(.*)$")
SQL_CREATE_VIEW_RE = re.compile(
    r"^create\s+(?:or\s+replace\s+)?(?:(?:global\s+|local\s+)?(temp|temporary)\s+)?"
    r"(?:recursive\s+)?view\s+" + _SQL_NOME + r"\s*(?:\([^)]*\)\s*)?"
    r"(?:with\s*\(([^)]*)\)\s*)?as\b(.*)$")
SQL_CREATE_MATVIEW_RE = re.compile(
    r"^create\s+materialized\s+view\s+(?:if\s+not\s+exists\s+)?" + _SQL_NOME + r"(.*)$")
SQL_VIEW_SCHEMA_RE = re.compile(
    r"^alter\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?" + _SQL_NOME
    + r"\s+set\s+schema\s+(?!public\b)")
# dados que o próprio usuário edita (supabase.auth.updateUser): não servem para permissão
SQL_USER_METADATA_RE = re.compile(r"\b(raw_)?user_meta_?data\b")
# condição que só pergunta "está logado?", escrita de outro jeito que não (true)
SQL_SO_LOGADO_RE = re.compile(
    r"\(*\s*(?:(?:\(\s*select\s+)?auth\.uid\(\s*\)(?:\s+as\s+\w+)?\s*\)?\s+is\s+not\s+null"
    r"|(?:\(\s*select\s+)?auth\.role\(\s*\)(?:\s+as\s+\w+)?\s*\)?\s*=\s*'authenticated'(?:::text)?)"
    r"\s*\)*")
SQL_ALTER_VIEW_RE = re.compile(
    r"^alter\s+view\s+(?:if\s+exists\s+)?" + _SQL_NOME + r"\s+(set|reset)\s*\(([^)]*)\)")
SQL_DROP_VIEW_RE = re.compile(r"^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$")
SQL_ACESSO_VIEW_RE = re.compile(
    r"^(grant|revoke)\s+(.+?)\s+on\s+(?:table\s+)?(.+?)\s+(?:to|from)\s+(.+)$")
SQL_INVOKER_RE = re.compile(r"\bsecurity_invoker\b(?:\s*=\s*'?(\w+)'?)?")
SQL_DOLLAR_RE = re.compile(r"\$[A-Za-z_]*\$")
SQL_ESCRITA = {"all", "insert", "update", "delete"}


def _sql_statements(texto: str) -> list[tuple[int, str]]:
    """
    Quebra um arquivo .sql em comandos (separados por ';'), devolvendo
    (linha onde o comando começa, texto). Pula comentários e não se confunde
    com ';' dentro de 'textos' ou do corpo $$...$$ das funções (o corpo vira
    um marcador, para as regras não olharem dentro dele).
    """
    comandos: list[tuple[int, str]] = []
    buf: list[str] = []
    linha, inicio, i, n = 1, 0, 0, len(texto)

    def marca():
        nonlocal inicio
        if not inicio:
            inicio = linha

    while i < n:
        c = texto[i]
        if texto.startswith("--", i):
            j = texto.find("\n", i)
            i = n if j < 0 else j
            continue
        if texto.startswith("/*", i):
            j = texto.find("*/", i + 2)
            j = n if j < 0 else j + 2
            linha += texto.count("\n", i, j)
            buf.append(" ")
            i = j
            continue
        if c == "'":
            marca()
            j = i + 1
            while j < n:
                if texto[j] == "'":
                    if texto.startswith("''", j):
                        j += 2
                        continue
                    break
                j += 1
            j = min(j + 1, n)
            buf.append(texto[i:j])
            linha += texto.count("\n", i, j)
            i = j
            continue
        if c == "$":
            m = SQL_DOLLAR_RE.match(texto, i)
            if m:
                marca()
                j = texto.find(m.group(), m.end())
                j = n if j < 0 else j + len(m.group())
                buf.append(" $corpo$ ")
                linha += texto.count("\n", i, j)
                i = j
                continue
        if c == ";":
            if inicio:
                comandos.append((inicio, "".join(buf)))
            buf, inicio = [], 0
            i += 1
            continue
        if c == "\n":
            linha += 1
        elif not c.isspace():
            marca()
        buf.append(c)
        i += 1
    if inicio and "".join(buf).strip():
        comandos.append((inicio, "".join(buf)))
    return comandos


def _sql_nome(schema: str | None, nome: str) -> tuple[str, str]:
    """('public', 'tabela') sem aspas e em minúsculas."""
    sc = (schema or "public.").rstrip(".").strip('"').lower()
    return sc, nome.strip('"').lower()


def _sql_comandos(texto: str):
    """Comandos com espaços normalizados e em minúsculas."""
    for linha, cmd in _sql_statements(texto):
        yield linha, " ".join(cmd.split()).lower()


# Sinais de que o SQL é de um banco com RLS/PostgREST (Supabase). Sem nenhum
# sinal no projeto, "tabela sem RLS" não se aplica: num SQLite, num Prisma ou
# num Postgres atrás de um back-end próprio ninguém chega na tabela com a chave anon.
_SQL_SINAL_SUPABASE = re.compile(
    r"(?i)\bauth\.(uid|jwt|role)\s*\(|\bauth\.users\b|\bstorage\.(buckets|objects)\b"
    r"|\bto\s+(anon|authenticated|service_role)\b|\brow\s+level\s+security\b|supabase")
_SINAL_SUPABASE = re.compile(r"(?i)supabase")


def _projeto_usa_supabase(root: str, excludes: list[str]) -> bool:
    """Algum arquivo do projeto (código, dependências, .env, pasta supabase/) cita o Supabase."""
    for p in _iter_project_files(root, excludes):
        if _SINAL_SUPABASE.search(_rel(p, root)):
            return True
        try:
            if _SINAL_SUPABASE.search(p.read_text(encoding="utf-8", errors="ignore")):
                return True
        except OSError:
            continue
    return False


def _sql_rls_ligado(textos: list[str]) -> set[tuple[str, str]]:
    """Tabelas que têm 'enable row level security' em algum arquivo .sql."""
    ligadas = set()
    for texto in textos:
        for _, cmd in _sql_comandos(texto):
            m = SQL_ALTER_TABLE_RE.match(cmd)
            if m and "enable row level security" in cmd:
                ligadas.add(_sql_nome(m.group(1), m.group(2)))
    return ligadas


def _sql_invoker(opcoes: str | None) -> bool | None:
    """security_invoker nas opções da view: ligado, desligado ou None (não citado)."""
    m = SQL_INVOKER_RE.search(opcoes or "")
    return None if not m else (m.group(1) or "true") in ("true", "on", "1", "yes")


def _le_auth_users(consulta: str) -> bool:
    return re.search(r'\bauth"?\."?users\b', consulta) is not None


def _sql_condicao(resto: str, parte: str) -> str:
    """O texto dentro de using (...) ou with check (...), com os parênteses contados."""
    m = re.search(r"\b" + parte.replace(" ", r"\s+") + r"\s*\(", resto)
    if not m:
        return ""
    nivel = 1
    for i in range(m.end(), len(resto)):
        nivel += {"(": 1, ")": -1}.get(resto[i], 0)
        if nivel == 0:
            return resto[m.end():i].strip()
    return ""


def _sql_nomes(lista: str) -> list[tuple[str, str]]:
    achados = (re.fullmatch(_SQL_NOME, x.strip()) for x in lista.split(","))
    return [_sql_nome(m.group(1), m.group(2)) for m in achados if m]


class ViewAberta(NamedTuple):
    nome: str
    filtra: bool         # já filtra pelo usuário logado (auth.uid())
    materializada: bool
    usuarios: bool       # lê auth.users (e-mail, telefone...)


def _sql_views_abertas(arquivos: list[tuple[str, str]]) -> dict[tuple[str, int], ViewAberta]:
    """
    Views que mostram dados sem respeitar o RLS, por (arquivo, linha): as comuns
    sem security_invoker (leem como dona) e as materializadas (não têm RLS).

    O 'alter view ... set (security_invoker = true)' pode estar em outro arquivo.
    A ordem importa: um 'create or replace view' sem a opção apaga a que já
    existia. Entre arquivos, a ordem só é conhecida em migrações numeradas da
    mesma pasta; nos outros casos o alter vale onde estiver.
    """
    # (arquivo, posição, linha, protege?, é drop?, view aberta)
    eventos: dict[tuple[str, str], list[tuple[str, int, int, bool, bool, ViewAberta | None]]] = {}
    fechadas: dict[tuple[str, str], set[str]] = {}
    abertas: set[tuple[str, str]] = set()
    for rel, texto in arquivos:
        for pos, (linha, cmd) in enumerate(_sql_comandos(texto)):
            if m := SQL_CREATE_VIEW_RE.match(cmd):
                if not m.group(1):
                    nome = _sql_nome(m.group(2), m.group(3))
                    view = ViewAberta(nome[1],
                                      re.search(r"\bauth\.(uid|jwt)\s*\(", m.group(5)) is not None,
                                      False, _le_auth_users(m.group(5)))
                    eventos.setdefault(nome, []).append(
                        (rel, pos, linha, bool(_sql_invoker(m.group(4))), False, view))
            elif m := SQL_CREATE_MATVIEW_RE.match(cmd):
                nome = _sql_nome(m.group(1), m.group(2))
                view = ViewAberta(nome[1], False, True, _le_auth_users(m.group(3)))
                eventos.setdefault(nome, []).append((rel, pos, linha, False, False, view))
            elif m := SQL_VIEW_SCHEMA_RE.match(cmd):
                eventos.setdefault(_sql_nome(m.group(1), m.group(2)), []).append(
                    (rel, pos, linha, True, False, None))
            elif m := SQL_ALTER_VIEW_RE.match(cmd):
                valor = _sql_invoker(m.group(4))
                if valor is not None:
                    eventos.setdefault(_sql_nome(m.group(1), m.group(2)), []).append(
                        (rel, pos, linha, valor and m.group(3) == "set", False,
                         ViewAberta(_sql_nome(m.group(1), m.group(2))[1], False, False, False)))
            elif m := SQL_DROP_VIEW_RE.match(cmd):
                for nome in _sql_nomes(m.group(1)):
                    eventos.setdefault(nome, []).append((rel, pos, linha, True, True, None))
            elif m := SQL_ACESSO_VIEW_RE.match(cmd):
                papeis = {p.strip().strip('"') for p in m.group(4).split(",")}
                le = re.search(r"\b(all|select)\b", m.group(2))
                for nome in _sql_nomes(m.group(3)) if le else []:
                    if m.group(1) == "revoke":
                        fechadas.setdefault(nome, set()).update(papeis)
                    elif papeis & {"anon", "authenticated", "public"}:
                        abertas.add(nome)

    def numero(rel: str) -> tuple[str, int] | None:
        pasta, _, nome = rel.rpartition("/")
        m = re.match(r"\d+", nome)
        return (pasta, int(m.group())) if m else None

    def depois(b, a) -> bool | None:
        """b roda depois de a? None = não dá para saber."""
        if b[0] == a[0]:
            return b[1] > a[1]
        nb, na = numero(b[0]), numero(a[0])
        if nb and na and nb[0] == na[0] and nb[1] != na[1]:
            return nb[1] > na[1]
        return None

    saida = {}
    for nome, lista in eventos.items():
        sem_acesso = fechadas.get(nome, set()) >= {"anon", "authenticated"} and nome not in abertas
        if nome[0] != "public" or sem_acesso:
            continue
        for ev in lista:
            if ev[3]:
                continue
            corrigida = any(o[3] and (depois(o, ev) or (depois(o, ev) is None and not o[4]))
                            for o in lista)
            if not corrigida:
                saida[(ev[0], ev[2])] = ev[5]
    return saida


def _sql_valores(tupla: str) -> list[str]:
    return [v.strip() for v in re.findall(r"'(?:[^']|'')*'|[^,]+", tupla)]


def _sql_bucket_publico(cmd: str) -> bool:
    """insert into storage.buckets (..., public) values (..., true) / update ... public = true."""
    if re.match(r"^update\s+storage\.buckets\s+set\b.*\bpublic\s*=\s*true\b", cmd):
        return True
    m = re.match(r"^insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*(.*)$", cmd)
    if not m:
        return False
    colunas = [c.strip().strip('"') for c in m.group(1).split(",")]
    if "public" not in colunas:
        return False
    i = colunas.index("public")
    for tupla in re.findall(r"\(((?:'(?:[^']|'')*'|[^()'])*)\)", m.group(2)):
        valores = _sql_valores(tupla)
        if i < len(valores) and valores[i] == "true":
            return True
    return False


def _sql_papeis(resto: str) -> set[str]:
    m = re.search(r"\bto\s+(.+?)(?=\s+using\b|\s+with\s+check\b|$)", resto)
    if not m:
        return {"public"}  # sem TO a policy vale para todo mundo
    return {p.strip().strip('"') for p in m.group(1).split(",")}


def _check_sql(texto: str, rel: str, rls_ligado: set[tuple[str, str]],
               supabase: bool = True,
               views: dict[tuple[str, int], ViewAberta] | None = None) -> list[Finding]:
    achados: list[Finding] = []

    def add(regra: str, linha: int, msg: str, fix: str, sev: str | None = None):
        if regra not in _CUSTOM_DISABLED:
            achados.append(Finding(tool="custom", severity=sev or RULE_INFO[regra][0],
                                   rule=regra, message=msg, file=rel, line=linha, fix=fix))

    if supabase:
        for (arquivo, linha), v in (views or {}).items():
            if arquivo != rel:
                continue
            usuarios = (M(" [lê auth.users: mostra e-mail e telefone dos usuários]") if v.usuarios
                        else "")
            if v.materializada:
                add("SG058", linha,
                    M("View materializada '{view}' no schema public: ela não tem RLS, e quem tem a "
                      "chave anon pode ler tudo o que está nela", view=v.nome) + usuarios,
                    M("Tire o acesso: revoke all on {view} from anon, authenticated; ou mude para um "
                      "schema privado: alter materialized view {view} set schema private; Se ela é "
                      "pública de propósito, marque: -- gate: ignore SG058", view=v.nome),
                    sev="HIGH" if v.usuarios else None)
            else:
                add("SG056", linha,
                    M("View '{view}' sem security_invoker: ela lê as tabelas como dona e passa "
                      "por cima do RLS (quem tem a chave anon pode ver todas as linhas)", view=v.nome)
                    + usuarios
                    + (M(" [a view já filtra pelo usuário logado: confira]") if v.filtra else ""),
                    M("Crie com: create view {view} with (security_invoker = true) as ... ou rode: "
                      "alter view {view} set (security_invoker = true); (Postgres 15 ou mais novo; "
                      "um create or replace view sem a opção desliga de novo). Se ela é pública de "
                      "propósito, marque: -- gate: ignore SG056", view=v.nome),
                    sev="MEDIUM" if v.filtra else None)

    vistas: set[tuple[str, str]] = set()
    for linha, cmd in _sql_comandos(texto):
        m = SQL_CREATE_TABLE_RE.match(cmd)
        if m:
            chave = _sql_nome(m.group(2), m.group(3))
            if (supabase and not m.group(1) and chave[0] == "public"
                    and chave not in rls_ligado and chave not in vistas):
                vistas.add(chave)
                add("SG023", linha,
                    M("Tabela '{tabela}' sem RLS: com a chave anon, qualquer pessoa lê e "
                      "altera os dados dela", tabela=chave[1]),
                    M("Logo depois do create table: alter table {tabela} enable row level "
                      "security; e crie policies só para o que cada usuário pode ver. "
                      "(Se você já ligou o RLS pelo painel, marque: -- gate: ignore SG023)",
                      tabela=chave[1]))
            continue

        m = SQL_ALTER_TABLE_RE.match(cmd)
        if m and "disable row level security" in cmd:
            add("SG024", linha,
                M("RLS desligado na tabela '{tabela}' (fica aberta para a chave anon)",
                  tabela=_sql_nome(m.group(1), m.group(2))[1]),
                "Remova o 'disable row level security' e crie policies para o acesso necessário.")
            continue

        m = SQL_POLICY_RE.match(cmd)
        if m:
            resto = m.group(3)
            tabela = _sql_nome(m.group(1), m.group(2))[1]
            if SQL_USER_METADATA_RE.search(resto):
                add("SG057", linha,
                    M("Policy em '{tabela}' decide a permissão por user_metadata, que o próprio "
                      "usuário pode editar (ele se dá o acesso que quiser)", tabela=tabela),
                    "Guarde o papel em app_metadata (só o servidor altera) ou numa tabela de perfis "
                    "protegida por RLS.")
            aberta = re.search(r"\b(using|with\s+check)\s*\(\s*true\s*\)", resto)
            cm = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", resto)
            comando = cm.group(1) if cm else "all"
            if not aberta:
                # "está logado?" libera para todos os logados, igual a 'to authenticated (true)'.
                # Ler é comum e intencional; policy restritiva só aperta as outras.
                condicao = _sql_condicao(resto, "with check" if comando == "insert" else "using")
                if (comando in SQL_ESCRITA and SQL_SO_LOGADO_RE.fullmatch(condicao)
                        and not re.search(r"\bas\s+restrictive\b", resto)):
                    add("SG025", linha,
                        M("Policy em '{tabela}' deixa qualquer usuário logado alterar ({comando}) "
                          "os dados de TODOS", tabela=tabela, comando=comando),
                        "Limite ao dono da linha: using (auth.uid() = user_id) with check "
                        "(auth.uid() = user_id).", sev="MEDIUM")
                continue
            papeis = _sql_papeis(resto)
            escreve = comando in SQL_ESCRITA
            if papeis & {"anon", "public"}:
                if escreve:
                    add("SG025", linha,
                        M("Policy em '{tabela}' deixa QUALQUER visitante gravar/alterar "
                          "({comando}) — using/with check (true)", tabela=tabela, comando=comando),
                        "Troque (true) por uma condição, por exemplo: using (auth.uid() = "
                        "user_id) e use 'to authenticated'.")
                else:
                    add("SG025", linha,
                        M("Policy em '{tabela}' deixa qualquer visitante ler TODAS as linhas "
                          "(using (true))", tabela=tabela),
                        "Se a tabela não é pública de propósito, use: to authenticated using "
                        "(auth.uid() = user_id).", sev="MEDIUM")
            elif "authenticated" in papeis and escreve:
                add("SG025", linha,
                    M("Policy em '{tabela}' deixa qualquer usuário logado alterar ({comando}) "
                      "os dados de TODOS", tabela=tabela, comando=comando),
                    "Limite ao dono da linha: using (auth.uid() = user_id) with check "
                    "(auth.uid() = user_id).", sev="MEDIUM")
            continue

        if (re.match(r"^create\s+(or\s+replace\s+)?(function|procedure)\b", cmd)
                and re.search(r"\bsecurity\s+definer\b", cmd)
                and not re.search(r"\bset\s+search_path\b", cmd)):
            add("SG026", linha,
                "Função SECURITY DEFINER sem search_path fixo (roda com poder de dono e pode "
                "ser enganada por objetos de outro schema)",
                "Acrescente na função: set search_path = '' (e use nomes completos, ex. "
                "public.tabela).")
            continue

        if _sql_bucket_publico(cmd):
            add("SG031", linha,
                "Bucket do Storage criado como público (qualquer pessoa com o link baixa "
                "os arquivos)",
                "Use public = false e gere links temporários (createSignedUrl). Público só "
                "para arquivos feitos para todos verem.")
            continue

        m = re.match(r"^grant\s+(.+?)\s+on\s+.+?\s+to\s+(.+)$", cmd)
        if m:
            privs = {p.strip().split()[0] for p in m.group(1).split(",") if p.strip()}
            quem = {p.strip().strip('"').split()[0] for p in m.group(2).split(",") if p.strip()}
            if privs & (SQL_ESCRITA | {"truncate"}) and quem & {"anon", "public"}:
                add("SG027", linha,
                    "GRANT de escrita para anon/public (só é seguro com RLS ligado e policies "
                    "restritas)",
                    "Dê só o necessário (ex.: grant select ... to anon) e confira o RLS da tabela.")
    return achados


# --------------------------------------------------------------------------- #
# Flask, olhando o projeto todo: CSRF, limite no login, cabeçalhos (SG028–SG030)
# --------------------------------------------------------------------------- #
FLASK_APP_RE = re.compile(r"\bFlask\(\s*__name__")
ESCRITA_RE = re.compile(r"""methods\s*=\s*[\[(][^\])]*['"](POST|PUT|PATCH|DELETE)['"]"""
                        r"""|@\w+\.(post|put|patch|delete)\(""", re.IGNORECASE)
LOGIN_ROTA_RE = re.compile(r"(?i)log_?in|sign_?in|entrar|logon|autentic|authenticate|/auth\b"
                           r"|/token\b")
SESSAO_RE = re.compile(r"\bsession\[|\bsession\.(get|pop)\(|flask_login|login_user\(")
CSRF_RE = re.compile(r"CSRFProtect|csrf\.init_app|FlaskForm|SeaSurf|csrf_token|X-CSRF"
                     r"""|SESSION_COOKIE_SAMESITE['"]?\]?\s*[=:]\s*['"](?i:lax|strict)""")
# limite que vale para TODAS as rotas (Flask-Limiter com padrão). Ter o Limiter no
# projeto não basta: sem padrão, só as rotas marcadas com @limiter.limit têm limite.
LIMITE_PADRAO_RE = re.compile(r"\b(default_limits|application_limits)\s*=\s*(?!None\b|\[\s*\])"
                              r"|\bRATELIMIT_(DEFAULT|APPLICATION)\b")
LIMITE_DECORATOR_RE = re.compile(r"@(\w+\.)+(shared_)?limit\(|@\w*limiter\b(?!\.exempt)", re.I)
# limiter.limit("5/minute")(login)  ou  (auth_bp)  ou  (app.view_functions["login"])
LIMITE_APLICADO_RE = re.compile(r"\.(?:shared_)?limit\([^\n]*?\)\s*\(([^\n]*)\)")
LIMITE_NOMEADO_RE = re.compile(r"(?m)^\s*(\w+)\s*=\s*[\w.]+\.(?:shared_)?limit\(\s*['\"f]")
# "bloqueado" sozinho (user.bloqueado) é o estado da conta, não um limite: só vale
# função que recebe algo, lista de bloqueios ou prazo (bloqueado_ate).
LIMITE_ROTA_RE = re.compile(r"(?i)tentativa|attempt|rate.?limit|lockout|too.?many|throttl"
                            r"|\blimiter\.(check|hit|test)\(|\.limit\(\s*['\"]"
                            r"|(?<![\w.])\w*bloque\w*\(|\w*bloque\w*\([^)\s]"
                            r"|\bbloqueios\b|\bbloqueio_\w|\bbloque\w*\[|\bin\s+\w*bloque"
                            r"|(bloque\w*|block\w*|lock\w*)_(ate|until)\b")
# responde 429 (Too Many Requests): é limite, seja qual for o nome da função.
# Só conta quem DEVOLVE 429; comparar o status de outra API (== 429) não conta.
RESPONDE_429_RE = re.compile(r"\babort\(\s*429\b|\breturn\b[^\n]*,\s*429\b|\)\s*,\s*429\s*$"
                             r"|\bstatus(_code)?\s*=\s*429\b|\braise\s+(\w+\.)*TooManyRequests\b"
                             r"|\b(abort\(|return\b[^\n]*,|status(_code)?\s*=)\s*(\w+\.)*"
                             r"TOO_MANY_REQUESTS\b", re.M)
CABECALHOS_RE = re.compile(r"(?i)talisman|x-frame-options|content-security-policy"
                           r"|frame-ancestors|secure_headers")


def _rotas_flask(lines: list[str]):
    """(linha do 1º decorator, texto dos decorators, nome da função, corpo) de cada rota."""
    i = 0
    while i < len(lines):
        if not ROUTE_RE.match(lines[i]):
            i += 1
            continue
        inicio, bloco = i, []
        while i < len(lines) and not lines[i].lstrip().startswith(("def ", "async def ")):
            bloco.append(lines[i])
            i += 1
        if i >= len(lines):
            break
        m = re.match(r"(\s*)(?:async\s+)?def\s+(\w+)", lines[i])
        recuo, nome = len(m.group(1)), m.group(2)
        corpo = []
        i += 1
        while i < len(lines):
            linha = lines[i]
            if linha.strip() and len(linha) - len(linha.lstrip()) <= recuo:
                break
            corpo.append(linha)
            i += 1
        yield inicio + 1, "\n".join(bloco), nome, "\n".join(corpo)


def _funcoes_py(lines: list[str]):
    """(decorators, nome, corpo) de cada função do arquivo."""
    decorators: list[str] = []
    for i, linha in enumerate(lines):
        m = re.match(r"(\s*)(?:async\s+)?def\s+(\w+)", linha)
        if not m:
            if linha.lstrip().startswith("@"):
                decorators.append(linha.strip())
            elif linha.strip():
                decorators = []
            continue
        corpo = []
        for prox in lines[i + 1:]:
            if (prox.strip() and len(prox) - len(prox.lstrip()) <= len(m.group(1))
                    and not prox.lstrip().startswith(")")):
                break
            corpo.append(prox)
        yield decorators, m.group(2), "\n".join(corpo)
        decorators = []


def _limites_do_projeto(pys: list[tuple[str, str]]) -> tuple[set[str], bool]:
    """(funções próprias que respondem 429, há um before_request que limita o login?)."""
    nomes: set[str] = set()
    geral = False
    for _, texto in pys:
        if not RESPONDE_429_RE.search(texto):
            continue
        for decorators, nome, corpo in _funcoes_py(texto.splitlines()):
            if not RESPONDE_429_RE.search(corpo) or any(map(ROUTE_RE.match, decorators)):
                continue
            nomes.add(nome)
            if any(re.search(r"\.before_(app_)?request\b", d) for d in decorators):
                so_algumas = re.search(r"\brequest\.(path|endpoint|url_rule|blueprint)\b", corpo)
                geral = geral or not so_algumas or LOGIN_ROTA_RE.search(corpo) is not None
    return nomes, geral


def _usa_funcao(trecho: str, nomes: set[str], modulos: set[str]) -> bool:
    """O trecho chama (ou usa como decorator) uma das funções? obj.metodo() não conta."""
    for m in re.finditer(r"(@)?(?:(\w+)\.)?\b(\w+)\b(\s*\()?", trecho):
        arroba, dono, nome, chamada = m.groups()
        if nome in nomes and (arroba or chamada) and (not dono or dono in modulos):
            return True
    return False


def _eh_teste(rel: str) -> bool:
    partes = rel.split("/")
    return any(p in ("tests", "test") for p in partes[:-1]) or partes[-1].startswith("test_")


def _check_flask_project(pys: list[tuple[str, str]], outros: str) -> list[Finding]:
    """
    Regras que só fazem sentido olhando o projeto todo (a proteção pode estar
    em outro arquivo). pys = [(arquivo, texto)] dos .py; outros = texto dos
    templates (para achar CSP em <meta>).
    """
    pys = [(rel, t) for rel, t in pys if not _eh_teste(rel)]
    tudo = "\n".join(t for _, t in pys)
    app_loc = None
    escrita: list[tuple[str, int]] = []
    logins: list[tuple[str, int, str]] = []
    funcoes_429, limite_geral = _limites_do_projeto(pys)
    modulos = {Path(rel).stem for rel, _ in pys}
    limite_padrao = LIMITE_PADRAO_RE.search(tudo) is not None
    aplicado_em = set(re.findall(r"\w+", " ".join(LIMITE_APLICADO_RE.findall(tudo))))
    funcoes_429 |= set(LIMITE_NOMEADO_RE.findall(tudo))
    for rel, texto in pys:
        lines = texto.splitlines()
        if app_loc is None:
            for n, linha in enumerate(lines, 1):
                if FLASK_APP_RE.search(linha) and not linha.lstrip().startswith("#"):
                    app_loc = (rel, n)
                    break
        for n, decorators, nome, corpo in _rotas_flask(lines):
            if not ESCRITA_RE.search(decorators):
                continue
            escrita.append((rel, n))
            caminho = " ".join(m.group(2) for m in map(ROUTE_RE.match, decorators.splitlines())
                               if m)
            eh_login = LOGIN_ROTA_RE.search(caminho) or LOGIN_ROTA_RE.search(nome)
            # decorators sem o caminho da rota: '/login/bloqueado' não é limite
            trecho = corpo + "\n" + "\n".join(d for d in decorators.splitlines()
                                              if not ROUTE_RE.match(d))
            acima = []  # @limiter.limit escrito acima do @app.route
            while n - 2 - len(acima) >= 0 and lines[n - 2 - len(acima)].lstrip().startswith("@"):
                acima.append(lines[n - 2 - len(acima)])
            trecho += "\n" + "\n".join(acima)
            donos = {nome, *re.findall(r"(?m)^\s*@(\w+)\.", decorators)} - {"app", "limiter"}
            isento = re.search(r"@\w+\.exempt\b", trecho)
            limitado = (limite_geral or (limite_padrao and not isento)
                        or LIMITE_DECORATOR_RE.search(trecho) or donos & aplicado_em
                        or LIMITE_ROTA_RE.search(trecho)
                        or RESPONDE_429_RE.search(corpo)
                        or _usa_funcao(trecho, funcoes_429, modulos))
            if eh_login and not limitado:
                logins.append((rel, n, caminho or nome))
    if app_loc is None and not escrita:
        return []

    achados: list[Finding] = []

    def add(regra, arquivo, linha, msg, fix):
        if regra not in _CUSTOM_DISABLED:
            achados.append(Finding(tool="custom", severity=RULE_INFO[regra][0], rule=regra,
                                   message=msg, file=arquivo, line=linha, fix=fix))

    if escrita and SESSAO_RE.search(tudo) and not CSRF_RE.search(tudo):
        rel, n = app_loc or escrita[0]
        add("SG028", rel, n,
            M("{n} rota(s) POST/PUT/DELETE usam login por sessão (cookie) e não há "
              "proteção CSRF: outro site pode fazer o navegador do usuário logado enviar ações",
              n=len(escrita)),
            "pip install flask-wtf e: from flask_wtf.csrf import CSRFProtect; CSRFProtect(app) "
            "(e {{ csrf_token() }} nos formulários). Mínimo: "
            "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'.")

    for rel, n, rota in logins:
        add("SG029", rel, n,
            M("Rota de login '{rota}' sem limite de tentativas (permite testar senhas "
              "sem parar)", rota=rota),
            "pip install flask-limiter e: limiter = Limiter(get_remote_address, app=app); "
            "@limiter.limit('5 per minute') na rota de login.")

    if app_loc and not CABECALHOS_RE.search(tudo) and not CABECALHOS_RE.search(outros):
        add("SG030", app_loc[0], app_loc[1],
            "App Flask sem cabeçalhos de segurança (Content-Security-Policy, "
            "X-Frame-Options): fica mais exposto a XSS e a ser embutido em sites falsos",
            "Use flask-talisman (Talisman(app)) ou um @app.after_request que defina "
            "X-Frame-Options: DENY e Content-Security-Policy.")
    return achados


def git_ignored_paths(root: str) -> set[str]:
    """
    Caminhos que o .gitignore manda ignorar (pastas terminam com '/').
    Vazio se não for repositório git ou se o git não estiver instalado.
    """
    if not tool_available("git"):
        return set()
    base = ["git", "-c", "core.quotePath=false", "-C", root]
    try:
        cp = _run(base + ["ls-files", "--others", "--ignored", "--exclude-standard",
                          "--directory", "-z"], 60)
    except (OSError, subprocess.SubprocessError):
        return set()
    if cp.returncode != 0:
        return set()
    return {_posix(x) for x in cp.stdout.split("\0") if x}


def _is_gitignored(rel: str, ignorados: set[str] | None) -> bool:
    if not ignorados or not rel or rel.startswith("("):
        return False
    rel = _posix(rel)
    if rel in ignorados:
        return True
    partes = rel.split("/")
    return any("/".join(partes[:k]) + "/" in ignorados for k in range(1, len(partes)))


def run_custom(ctx: ScanContext) -> list[Finding]:
    """Regras próprias para projetos Flask/Supabase. Não precisa instalar nada."""
    path = ctx.root
    findings: list[Finding] = []
    arquivos = (_iter_project_files(path, ctx.excludes) if ctx.changed is None
                else _iter_changed_files(ctx))
    sqls: list[tuple[str, str]] = []
    pys: list[tuple[str, str]] = []
    templates: list[str] = []
    cita_supabase = False
    for p in arquivos:
        ext = p.suffix.lower()
        rel = _rel(p, path)
        env = _eh_env(p.name)
        # o .env costuma estar no .gitignore, mas NEXT_PUBLIC_/VITE_ dele vão pro
        # navegador no build do mesmo jeito: esse arquivo é sempre lido
        if _is_gitignored(rel, ctx.gitignored) and not env:
            continue
        try:
            texto = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = texto.splitlines()
        if not cita_supabase and (_SINAL_SUPABASE.search(rel) or _SINAL_SUPABASE.search(texto)):
            cita_supabase = True
        if env:
            ext = ".env"
        infra = _tipo_infra(rel, p.name)
        if infra == "docker":
            ext = ".dockerfile"
        codigo = _py_sem_comentarios(texto) if ext in PY_EXT else None
        if ext in SQL_EXT:
            sqls.append((rel, texto))
        elif ext in PY_EXT:
            pys.append((rel, "\n".join(codigo)))
        elif ext in TEMPLATE_EXT:
            templates.append(texto)
        # biblioteca/bundle (.min.js, jquery.js, vendor/): só procura segredo vazado
        minificado = _eh_biblioteca(rel, p.name, lines)
        regras = [r for r in LINE_RULES
                  if ext in r["ext"] and r["id"] not in _CUSTOM_DISABLED
                  and (not minificado or r.get("segredo"))
                  and not (r.get("arquivo") and not r["arquivo"].search(p.name))
                  and not (r.get("unless_file") and r["unless_file"].search(texto))]
        # num .html, regra "so_script" só olha código: <script> e atributos on...=
        # (o texto da página pode só citar eval() num tutorial)
        script_html = _linhas_de_script(texto) if ext in (".html", ".htm") else None

        for n, linha in enumerate(lines, 1):
            if codigo is not None:
                so_codigo = codigo[n - 1] if n <= len(codigo) else linha
            else:
                so_codigo = "" if _is_comment(linha, ext) or (env and linha.lstrip()
                                                               .startswith("#")) else linha
            for r in regras:
                # chave vazada em comentário continua vazada: regras de segredo leem tudo
                texto_regra = linha if r.get("segredo") else so_codigo
                if not texto_regra:
                    continue
                if (r.get("so_script") and script_html is not None and n not in script_html
                        and not _ATRIBUTO_ON_RE.search(linha)):
                    continue
                alvo = r["strip"].sub("", texto_regra) if r.get("strip") else texto_regra
                if r.get("continua") and _LINHA_CONTINUA_RE.search(alvo):
                    prox = _proxima_linha_de_codigo(lines, n, ext)
                    if prox:
                        prox = r["strip"].sub("", prox) if r.get("strip") else prox
                        alvo = alvo.rstrip() + " " + prox
                if r.get("continua") and _INNER_HTML_RE.search(alvo):
                    alvo = _junta_expressao(alvo, lines, n, ext, r.get("strip"))
                if r["re"].search(alvo) and not (r.get("unless") and r["unless"].search(texto_regra)):
                    findings.append(Finding(
                        tool="custom", severity=r["sev"], rule=r["id"],
                        message=r["msg"], file=rel, line=n, fix=r["fix"],
                    ))
            if ext in FRONT_EXT and "SG013" not in _CUSTOM_DISABLED:
                for tok in JWT_RE.findall(linha):
                    if _jwt_role(tok) == "service_role":
                        findings.append(Finding(
                            tool="custom", severity="CRITICAL", rule="SG013",
                            message="Chave service_role do Supabase dentro do front-end "
                                    "(dá acesso TOTAL ao banco pra qualquer visitante)",
                            file=rel, line=n,
                            fix="Revogue/rotacione a chave no painel do Supabase. No front-end "
                                "use só a chave anon com RLS ligado.",
                        ))

        if ext in FRONT_EXT | TEMPLATE_EXT and not minificado:
            findings.extend(_check_front_file(texto, rel, ext))
        if infra:
            findings.extend(_check_infra(infra, texto, rel))
        if ext in PY_EXT and "SG015" not in _CUSTOM_DISABLED:
            findings.extend(_check_admin_routes(codigo, rel))
        if ext in PY_EXT and "SG001" not in _CUSTOM_DISABLED:
            findings.extend(_check_multiline_run(codigo, rel))
        if ext in PY_EXT and "SG004" not in _CUSTOM_DISABLED:
            findings.extend(_check_indirect_sql(codigo, rel))

    if sqls:
        # o 'enable row level security' pode estar em outra migração: olha todas
        if ctx.changed is None:
            todos = sqls
        else:
            todos = []
            for p in _iter_project_files(path, ctx.excludes):
                if (p.suffix.lower() in SQL_EXT
                        and not _is_gitignored(_rel(p, path), ctx.gitignored)):
                    try:
                        todos.append((_rel(p, path),
                                      p.read_text(encoding="utf-8", errors="ignore")))
                    except OSError:
                        continue
        ligadas = _sql_rls_ligado([t for _, t in todos])
        views = _sql_views_abertas(todos)
        supabase = (cita_supabase or any(_SQL_SINAL_SUPABASE.search(t) for _, t in todos)
                    or (ctx.changed is not None and _projeto_usa_supabase(path, ctx.excludes)))
        for rel, texto in sqls:
            findings.extend(_check_sql(texto, rel, ligadas, supabase, views))

    if pys and not {"SG028", "SG029", "SG030"} <= _CUSTOM_DISABLED:
        if ctx.changed is not None:
            # a proteção pode estar num arquivo que não mudou: lê o projeto todo
            pys, templates = [], []
            for p in _iter_project_files(path, ctx.excludes):
                rel = _rel(p, path)
                ext = p.suffix.lower()
                if ext not in PY_EXT | TEMPLATE_EXT or _is_gitignored(rel, ctx.gitignored):
                    continue
                try:
                    texto = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if ext in PY_EXT:
                    pys.append((rel, "\n".join(_py_sem_comentarios(texto))))
                else:
                    templates.append(texto)
        findings.extend(_check_flask_project(pys, "\n".join(templates)))

    # código de teste não vai pra produção: avisa (LOW) mas não reprova.
    # Segredo vazado continua grave em qualquer arquivo.
    for f in findings:
        if (f.rule not in _REGRAS_DE_SEGREDO and f.severity != "LOW"
                and _eh_arquivo_de_teste(f.file)):
            f.message += M(" [arquivo de teste: era {sev}]", sev=f.severity)
            f.severity = "LOW"
        # código de exemplo/tutorial/demo também não é o app: mesma regra
        elif (ctx.examples_low and f.rule not in _REGRAS_DE_SEGREDO
                and f.severity not in ("LOW", "INFO") and _eh_codigo_de_exemplo(f.file)):
            f.message += M(" [código de exemplo: era {sev}]", sev=f.severity)
            f.severity = "LOW"

    checar_gitignore = ctx.changed is None or any(
        Path(r).name in (".gitignore", ".env") for r in ctx.changed)
    if "SG014" not in _CUSTOM_DISABLED and checar_gitignore:
        findings.extend(_check_gitignore(path))
    return findings


# =========================================================================== #
# Runners das ferramentas externas
# =========================================================================== #
def run_bandit(ctx: ScanContext) -> list[Finding]:
    if ctx.changed is not None:
        alvos = ctx.changed_abs(PY_EXT)
        if not alvos:
            raise ScannerSkip(T("nenhum arquivo .py mudou"))
        cmd = ["bandit", "-f", "json", "-q", *alvos]
    else:
        cmd = ["bandit", "-r", ctx.root, "-f", "json", "-q"]
        if ctx.excludes:
            padroes = []
            for d in ctx.excludes:
                padroes += [f"*/{d}/*", f"*\\{d}\\*", f"./{d}"]
            cmd += ["-x", ",".join(padroes)]
    cp = _run(cmd, ctx.timeout)
    findings: list[Finding] = []
    data = _json_do_scanner(cp)
    mapa = {"LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"}
    for r in data.get("results", []):
        sev = mapa.get(str(r.get("issue_severity", "LOW")).upper(), "LOW")
        # B324 (md5/sha1) acusa todo hash fraco, até o do Gravatar ou de cache:
        # só reprova quando a linha mexe com senha
        if (r.get("test_id") == "B324" and sev == "HIGH"
                and not re.search(r"(?i)pass|senha|pwd|credential", str(r.get("code", "")))):
            sev = "MEDIUM"
        findings.append(Finding(
            tool="bandit",
            severity=sev,
            message=r.get("issue_text", "problema de segurança"),
            file=r.get("filename", ""),
            line=r.get("line_number", 0),
            rule=r.get("test_id", ""),
            cwe=_cwe_normalizada((r.get("issue_cwe") or {}).get("id", "")),
        ))
    return findings


def run_pip_audit(ctx: ScanContext) -> list[Finding]:
    if not ctx.deps_changed():
        raise ScannerSkip(T("nenhuma dependência mudou"))
    # Só audita o que o PROJETO declara. Sem arquivo, o pip-audit sozinho
    # audita o Python que roda o gate (pip, semgrep...), que não é do projeto.
    raiz = Path(ctx.root)
    req = raiz / "requirements.txt"
    if req.exists():
        cmd = ["pip-audit", "-r", str(req), "-f", "json"]
    elif _pyproject_com_dependencias(raiz / "pyproject.toml"):
        req = raiz / "pyproject.toml"
        cmd = ["pip-audit", "-f", "json", str(raiz)]
    else:
        raise ScannerSkip(T("sem requirements.txt nem pyproject.toml com [project] para auditar"))
    limite, reserva = _divide_tempo(ctx.timeout)
    try:
        cp = _run(cmd, limite)
    except subprocess.TimeoutExpired:
        motivo = T("não deu para descobrir as versões a tempo ({s}s), o que costuma ser "
                   "biblioteca que não combina com outra (teste: pip install --dry-run)", s=limite)
        return _pip_audit_versoes_fixas(req, reserva, motivo)
    try:
        data = _json_do_scanner(cp)
    except ScannerError as e:
        if "conflicting dependencies" in (cp.stderr or "") + (cp.stdout or ""):
            motivo = T("{arquivo} tem versões que não instalam juntas", arquivo=req.name)
            return _pip_audit_versoes_fixas(req, reserva, motivo)
        raise ScannerError(str(e).replace(str(req), req.name)) from None
    return _parse_pip_audit(data, req)


def _divide_tempo(total: int) -> tuple[int, int]:
    """(tempo da consulta completa, tempo guardado para a reserva); a soma é o limite."""
    reserva = min(60, max(1, total // 4))
    return max(1, total - reserva), reserva


_REQ_FIXA_RE = re.compile(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)")


def _linhas_requirements(req: Path, vistos: set[Path] | None = None) -> list[str]:
    """Itens do requirements, sem comentário, seguindo os '-r outro.txt'."""
    vistos = set() if vistos is None else vistos
    if req.resolve() in vistos:
        return []
    vistos.add(req.resolve())
    try:
        texto = req.read_text(encoding="utf-8-sig", errors="ignore")
    except OSError:
        return [f"-r {req.name}"]
    itens: list[str] = []
    for bruta in re.sub(r"\\\r?\n", " ", texto).splitlines():
        linha = re.sub(r"(^|\s)#.*$", "", bruta).strip()
        m = re.match(r"(?:-r\s*|--requirement[\s=]+)(\S+)", linha)
        if m:
            itens += _linhas_requirements(req.parent / m.group(1), vistos)
        elif linha:
            itens.append(linha)
    return itens


def _itens_pyproject(caminho: Path) -> list[str]:
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:
        return []
    try:
        dados = tomllib.loads(caminho.read_text(encoding="utf-8-sig"))
        return [str(x) for x in dados["project"].get("dependencies") or []]
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return []


def _versoes_fixas(itens: list[str]) -> tuple[dict[str, str], list[str]]:
    """({pacote: 'pacote==versão'}, nomes dos que não têm uma versão exata)."""
    fixas: dict[str, str] = {}
    sem_versao: list[str] = []
    for item in itens:
        if item.startswith("-") and not re.match(r"-r\b|-e\b|--editable\b", item):
            continue  # opção do pip (--index-url...), não é biblioteca
        spec = re.split(r"\s*;|\s+--hash\b", item, maxsplit=1)[0].strip()
        m = _REQ_FIXA_RE.fullmatch(spec)
        if m and _pkg_key(m.group(1)) not in fixas:
            fixas[_pkg_key(m.group(1))] = f"{m.group(1)}=={m.group(2)}"
            continue
        # link pode ter senha/token: nunca vai inteiro para o relatório
        nome = re.match(r"[A-Za-z0-9][\w.-]*(?!\S*://)", spec)
        sem_versao.append(spec if m else nome.group() if nome else T("(item por link ou pasta)"))
    return fixas, list(dict.fromkeys(sem_versao))


def _lista_curta(nomes: list[str], maximo: int = 15) -> str:
    txt = ", ".join(nomes[:maximo])
    return txt + (T(" e mais {n}", n=len(nomes) - maximo) if len(nomes) > maximo else "")


def _pip_audit_versoes_fixas(req: Path, limite: int, motivo: str) -> list[Finding]:
    """
    Reserva do pip-audit: consulta só o que tem versão exata (==), sem instalar
    nem procurar as dependências indiretas. Sempre termina em ScannerParcial
    (com os achados) ou ScannerError: nunca parece uma conferência completa.
    """
    itens = _itens_pyproject(req) if req.name == "pyproject.toml" else _linhas_requirements(req)
    fixas, faltou = _versoes_fixas(itens)
    if not fixas:
        raise ScannerError(motivo + T("; nenhuma biblioteca tem versão exata (==) para conferir "
                                      "separado"))
    with tempfile.TemporaryDirectory(prefix="sg_pins_") as pasta:
        lista = Path(pasta) / "requirements.txt"
        lista.write_text("\n".join(fixas.values()) + "\n", encoding="utf-8")
        try:
            data = _json_do_scanner(_run(["pip-audit", "-r", str(lista), "--no-deps",
                                          "--disable-pip", "-f", "json"], limite))
        except (subprocess.TimeoutExpired, ScannerError):
            raise ScannerError(motivo + T("; a consulta só das versões exatas também "
                                          "falhou")) from None
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    vistas = {_pkg_key(d.get("name", "")) for d in deps if not d.get("skip_reason")}
    faltou = [f for k, f in fixas.items() if k not in vistas] + faltou
    motivo += T("; conferi só as {n} com versão exata (==)", n=len(fixas.keys() & vistas))
    if faltou:
        motivo += T("; sem conferir: {lista}", lista=_lista_curta(faltou))
    raise ScannerParcial(motivo + T("; as indiretas também ficaram de fora"),
                         _parse_pip_audit(data, req))


def _parse_pip_audit(data, req: Path) -> list[Finding]:
    findings: list[Finding] = []
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    cache: dict = {}
    for dep in deps:
        name = dep.get("name", "?")
        versao = dep.get("version", "")
        linha, indireta = _dep_line(str(req), name, cache)
        for vuln in dep.get("vulns", []) or []:
            vid = vuln.get("id", "vuln")
            versoes = vuln.get("fix_versions", []) or []
            fixv = ", ".join(versoes)
            msg = M("{pacote} {versao}: {vid} — dependência vulnerável",
                    pacote=name, versao=versao, vid=vid)
            if indireta:
                msg += M(" (indireta)")
            if fixv:
                msg += M(" (corrigido em {versoes})", versoes=fixv)
            findings.append(Finding(
                tool="pip-audit", severity="HIGH", message=msg,
                file=req.name,
                line=linha, rule=vid,
                fix=M("Atualize {pacote} para {versao}.", pacote=name, versao=fixv) if fixv else "",
                package=name, aliases=[vid, *(vuln.get("aliases") or [])],
                fix_version=min(versoes, key=_ver_key) if versoes else "",
                indirect=indireta,
            ))
    return findings


def _cvss_to_sev(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return ""
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return ""


def parse_osv_json(data: dict, excludes: list[str]) -> list[Finding]:
    """Converte a saída JSON do osv-scanner em Findings (um por grupo de vuln)."""
    findings: list[Finding] = []
    gh_map = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
              "MEDIUM": "MEDIUM", "LOW": "LOW"}
    cache: dict = {}
    for res in data.get("results", []) or []:
        origem = (res.get("source") or {}).get("path", "")
        if _in_excluded(origem, excludes):
            continue
        for pkg in res.get("packages", []) or []:
            info = pkg.get("package", {}) or {}
            nome, versao = info.get("name", "?"), info.get("version", "")
            eco = info.get("ecosystem", "")
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities", []) or []}
            grupos = pkg.get("groups") or [{"ids": [vid]} for vid in vulns]
            linha, indireta = _dep_line(origem, nome, cache) if origem else (0, False)
            for g in grupos:
                ids = g.get("ids", []) or []
                if not ids:
                    continue
                sev = _cvss_to_sev(g.get("max_severity"))
                if not sev:
                    for vid in ids:
                        ds = (vulns.get(vid, {}).get("database_specific") or {})
                        sev = gh_map.get(str(ds.get("severity", "")).upper(), "")
                        if sev:
                            break
                sev = sev or "HIGH"
                principal = next((i for i in ids if i.startswith("GHSA")), ids[0])
                resumo = (vulns.get(principal, {}) or {}).get("summary", "")
                corrigidas = [c for c in (_osv_fixed(vulns.get(i, {}) or {}, nome, versao)
                                          for i in ids) if c]
                fixv = max(corrigidas, key=_ver_key) if corrigidas else ""
                msg = Texto(f"{nome} {versao} ({eco}): {principal}")
                msg.partes = ((str(msg), {}),)
                if indireta:
                    msg += M(" (indireta)")
                if resumo:
                    msg += f" — {resumo}"
                if fixv:
                    dica = M("Atualize {pacote} para {versao} ou mais nova.", pacote=nome, versao=fixv)
                else:
                    dica = M("Atualize {pacote} para uma versão corrigida.", pacote=nome)
                if indireta:
                    dica += M(" Ela vem de outro pacote: atualize o pacote principal ou fixe "
                              "{pacote}>={versao} no {arquivo}.", pacote=nome, versao=fixv or "X",
                              arquivo=Path(origem).name)
                findings.append(Finding(
                    tool="osv-scanner", severity=sev, message=msg,
                    file=origem, line=linha, rule=principal,
                    fix=dica, fix_version=fixv, indirect=indireta,
                    package=nome,
                    aliases=list(dict.fromkeys([
                        *ids, *(g.get("aliases") or []),
                        *(a for vid in ids for a in (vulns.get(vid, {}) or {}).get("aliases") or []),
                    ])),
                ))
    return findings


def run_osv(ctx: ScanContext) -> list[Finding]:
    if not ctx.deps_changed():
        raise ScannerSkip(T("nenhuma dependência mudou"))
    ultimo = None
    limite, reserva = _divide_tempo(ctx.timeout)
    for cmd in (["osv-scanner", "scan", "source", "-r", "--format", "json", ctx.root],
                ["osv-scanner", "--format", "json", "-r", ctx.root]):
        try:
            cp = _run(cmd, limite)
        except subprocess.TimeoutExpired:
            return _osv_sem_resolver(ctx, limite, reserva)
        if "No package sources found" in (cp.stdout or "") + (cp.stderr or ""):
            raise ScannerSkip(T("nenhum arquivo de dependências no projeto"))
        try:
            data = json.loads(cp.stdout or "")
        except json.JSONDecodeError:
            ultimo = cp
            continue  # versão antiga do osv-scanner: tenta a sintaxe antiga
        return parse_osv_json(data, ctx.excludes)
    raise ScannerError(_erro_curto(ultimo)) if ultimo else ScannerError(T("sem saída"))


def _osv_sem_resolver(ctx: ScanContext, gasto: int, limite: int) -> list[Finding]:
    """
    Reserva do osv-scanner: confere só o que está escrito nos arquivos, sem
    procurar as dependências indiretas (é isso que trava quando as versões não
    combinam). Lockfile já traz tudo e não perde nada.
    """
    motivo = T("não deu para descobrir as dependências indiretas a tempo ({s}s)", s=gasto)
    try:
        cp = _run(["osv-scanner", "scan", "source", "-r", "--no-resolve", "--format", "json",
                   ctx.root], limite)
        data = json.loads(cp.stdout or "")
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        raise ScannerError(motivo) from None
    raise ScannerParcial(
        motivo + T("; conferi só o que está escrito nos arquivos (em 'lib>=1.0', a versão 1.0) "
                   "e as indiretas ficaram sem conferir"),
        parse_osv_json(data, ctx.excludes))


# --------------------------------------------------------------------------- #
# Exploração real: CISA KEV e EPSS (só para dependências vulneráveis)
# --------------------------------------------------------------------------- #
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_LIMIAR_PADRAO = 0.1   # 10% de chance de exploração em 30 dias já é o topo da lista
INTEL_TIMEOUT = 15
INTEL_CACHE_HORAS = 24
_INTEL_LOTE = 50           # CVEs por consulta ao EPSS
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _cache_dir() -> Path:
    if os.environ.get("SECURITY_GATE_CACHE"):
        return Path(os.environ["SECURITY_GATE_CACHE"])
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "security-gate"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "security-gate"


def _baixar_json(url: str):
    import urllib.request
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": f"security-gate/{__version__}"})
    with urllib.request.urlopen(req, timeout=INTEL_TIMEOUT) as r:  # noqa: S310 — URL fixa, https
        return json.loads(r.read().decode("utf-8"))


def _agora() -> datetime:
    return datetime.now()


def _ler_cache_intel() -> dict:
    try:
        dados = json.loads((_cache_dir() / "exploracao.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return dados if isinstance(dados, dict) else {}


def _gravar_cache_intel(dados: dict) -> None:
    try:
        pasta = _cache_dir()
        pasta.mkdir(parents=True, exist_ok=True)
        tmp = pasta / "exploracao.json.tmp"
        tmp.write_text(json.dumps(dados), encoding="utf-8")
        tmp.replace(pasta / "exploracao.json")
    except OSError:
        pass  # sem cache: na próxima vez baixa de novo


def _fresco(quando, agora: datetime) -> bool:
    try:
        idade = (agora - datetime.fromisoformat(str(quando))).total_seconds()
    except (TypeError, ValueError):
        return False
    return 0 <= idade < INTEL_CACHE_HORAS * 3600


def _erro_rede(e: Exception) -> str:
    return (str(getattr(e, "reason", "")) or str(e) or type(e).__name__)[:120]


def buscar_kev(cache: dict, agora: datetime, avisos: list) -> set[str]:
    """CVEs do catálogo KEV da CISA (baixado no máximo 1x por dia)."""
    kev = cache.get("kev") if isinstance(cache.get("kev"), dict) else {}
    guardadas = [c for c in kev.get("cves") or [] if isinstance(c, str)]
    if guardadas and _fresco(kev.get("em"), agora):
        return set(guardadas)
    try:
        dados = _baixar_json(KEV_URL)
        cves = sorted({str(v.get("cveID", "")).strip().upper()
                       for v in dados.get("vulnerabilities", []) or [] if isinstance(v, dict)}
                      - {""})
        if not cves:
            raise ValueError(T("lista vazia"))
    except Exception as e:  # noqa: BLE001 — sem rede ou resposta estranha: o gate segue
        if guardadas:
            avisos.append(T("CISA KEV indisponível ({erro}); usando a cópia de {data}",
                            erro=_erro_rede(e), data=str(kev.get("em", ""))[:10]))
        else:
            avisos.append(T("CISA KEV indisponível ({erro})", erro=_erro_rede(e)))
        return set(guardadas)
    cache["kev"] = {"em": agora.isoformat(timespec="seconds"), "cves": cves}
    return set(cves)


def buscar_epss(cves: list[str], cache: dict, agora: datetime,
                avisos: list) -> dict[str, tuple[float, float]]:
    """{CVE: (epss, percentil)} pela API do FIRST, com cache de 1 dia por CVE."""
    guardado = cache.get("epss") if isinstance(cache.get("epss"), dict) else {}
    cache["epss"] = guardado
    saida: dict[str, tuple[float, float]] = {}

    def _usa(c: str) -> None:
        g = guardado.get(c)
        if isinstance(g, dict):
            with contextlib.suppress(KeyError, TypeError, ValueError):
                saida[c] = (float(g["epss"]), float(g["pct"]))

    faltam = []
    for c in cves:
        g = guardado.get(c)
        if isinstance(g, dict) and _fresco(g.get("em"), agora):
            _usa(c)
        else:
            faltam.append(c)
    em = agora.isoformat(timespec="seconds")
    for i in range(0, len(faltam), _INTEL_LOTE):
        lote = [c for c in faltam[i:i + _INTEL_LOTE] if _RE_CVE.fullmatch(c)]
        if not lote:
            continue
        try:
            dados = _baixar_json(f"{EPSS_URL}?cve={','.join(lote)}")
            itens = dados.get("data", []) or []
        except Exception as e:  # noqa: BLE001 — sem rede: usa o que tiver guardado
            avisos.append(T("EPSS indisponível ({erro})", erro=_erro_rede(e)))
            for c in faltam[i:]:
                _usa(c)
            break
        for item in itens:
            if not isinstance(item, dict):
                continue
            c = str(item.get("cve", "")).upper()
            try:
                nota, pct = float(item["epss"]), float(item["percentile"])
            except (KeyError, TypeError, ValueError):
                continue
            guardado[c] = {"epss": nota, "pct": pct, "em": em}
            saida[c] = (nota, pct)
    return saida


def cves_do_achado(f: Finding) -> list[str]:
    return sorted({a.upper() for a in [f.rule, *f.aliases]
                   if _RE_CVE.fullmatch(str(a).upper())})


def aplicar_exploracao(achados: list[Finding], limiar: float, avisos: list) -> tuple[int, int]:
    """
    Marca as dependências exploradas de verdade e sobe a gravidade:
    na lista KEV da CISA -> CRITICAL; EPSS >= limiar -> pelo menos HIGH.
    Nunca rebaixa. Retorna (quantas na KEV, quantas com EPSS alto).
    """
    deps = [f for f in achados if f.package and cves_do_achado(f)]
    if not deps:
        return 0, 0
    agora, cache = _agora(), _ler_cache_intel()
    kev = buscar_kev(cache, agora, avisos)
    epss = buscar_epss(sorted({c for f in deps for c in cves_do_achado(f)}), cache, agora, avisos)
    _gravar_cache_intel(cache)
    n_kev = n_epss = 0
    for f in deps:
        meus = cves_do_achado(f)
        f.kev = any(c in kev for c in meus)
        notas = [epss[c] for c in meus if c in epss]
        if notas:
            f.epss, f.epss_percentile = max(notas)
        alta = f.epss_high = f.epss is not None and f.epss >= limiar
        n_kev += f.kev
        n_epss += alta
        alvo = "CRITICAL" if f.kev else ("HIGH" if alta else "")
        if alvo and SEVERITY_ORDER[alvo] > SEVERITY_ORDER.get(f.severity.upper(), 0):
            f.original_severity = f.severity
            f.severity = alvo
    return n_kev, n_epss


def _pct(x: float) -> str:
    v = round(x * 100, 1)
    if v >= 100 and x < 1:
        v = 99.9  # 0.9997 não é "100%" de chance
    return f"{v:.1f}".rstrip("0").rstrip(".")


def exploracao_texto(f: Finding) -> str:
    """'explorada ativamente (CISA KEV) · EPSS 94% · era HIGH' (partes que existirem)."""
    partes = []
    if f.kev:
        partes.append(T("explorada ativamente (CISA KEV)"))
    if f.epss is not None:
        partes.append(T("EPSS {p}% de chance de exploração em 30 dias", p=_pct(f.epss)))
    if f.original_severity:
        partes.append(T("era {sev}", sev=f.original_severity))
    return " · ".join(partes)


def run_gitleaks(ctx: ScanContext) -> list[Finding]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        report = tf.name
    try:
        # --redact: o valor do segredo nunca é gravado no relatório temporário
        cp = _run(["gitleaks", "detect", "--source", ctx.root, "--no-git", "--redact",
                   "--report-format", "json", "--report-path", report], ctx.timeout)
        try:
            data = json.loads(Path(report).read_text(encoding="utf-8") or "[]")
        except (json.JSONDecodeError, FileNotFoundError):
            data = None
        if cp.returncode not in (0, 1) and not data:  # 1 = achou segredo
            raise ScannerError(_erro_curto(cp))
        data = data or []
    finally:
        Path(report).unlink(missing_ok=True)
    findings: list[Finding] = []
    for leak in data or []:
        arquivo = leak.get("File", "")
        if _in_excluded(arquivo, ctx.excludes):
            continue
        findings.append(Finding(
            tool="gitleaks", severity="CRITICAL",
            message=M("segredo exposto: {regra}", regra=leak.get('RuleID', 'secret')),
            file=arquivo, line=leak.get("StartLine", 0),
            rule=leak.get("RuleID", ""),
            fix="Revogue o segredo no serviço de origem e mova para o .env.",
        ))
    return findings


# --------------------------------------------------------------------------- #
# Regras de fluxo de dado (taint) para o semgrep
# --------------------------------------------------------------------------- #
# Seguem o dado que vem da requisição (request.args, req.body...) até um ponto
# perigoso (SQL, shell, arquivo, URL...), mesmo passando por variáveis no meio.
# Ficam em Python (dicionários) e viram um arquivo .yaml na hora de rodar:
# JSON também é YAML válido, então não precisa de biblioteca nenhuma.

def _mv_regex(var: str, regex: str) -> dict:
    return {"metavariable-regex": {"metavariable": var, "regex": regex}}


def _sink(*padroes: str, foco: str = "", nao: tuple[str, ...] = (), extra: tuple = ()) -> dict:
    """Sink: um ou mais padrões; 'foco' = só aquele argumento conta."""
    corpo: list[dict] = [{"pattern-either": [{"pattern": p} for p in padroes]}]
    corpo += [{"pattern-not": p} for p in nao]
    corpo += list(extra)
    if foco:
        corpo.append({"focus-metavariable": foco})
    return {"patterns": corpo}


_PY_FONTES = [
    # Flask (request.args/form/json...), Django e DRF (request.GET/POST/data...)
    {"patterns": [
        {"pattern-either": [{"pattern": "request.$A"}, {"pattern": "request.$A(...)"}]},
        _mv_regex("$A", r"^(args|form|values|json|data|files|cookies|headers|view_args|"
                        r"get_json|get_data|stream|GET|POST|COOKIES|FILES|META|body|"
                        r"query_params)$"),
    ]},
    # parâmetro da rota do Flask: @app.route("/u/<nome>") def ver(nome)
    {"patterns": [
        {"pattern-inside": "@$APP.route(...)\ndef $F(..., $P, ...):\n  ...\n"},
        {"pattern": "$P"},
    ]},
]

# só o que é texto: request.files["f"] é um arquivo aberto, não um caminho
_PY_FONTES_TEXTO = [
    {"patterns": [
        {"pattern": "request.$A"},
        _mv_regex("$A", r"^(args|form|values|json|cookies|headers|view_args|GET|POST|"
                        r"COOKIES|META|query_params)$"),
    ]},
    {"pattern": "request.get_json(...)"},
    _PY_FONTES[1],
]

_JS_FONTES = [
    # Express / Koa / Next: req.query, req.body, req.params, request.nextUrl...
    {"patterns": [
        {"pattern": "$REQ.$A"},
        _mv_regex("$REQ", r"^(req|request|ctx|ctx\.request)$"),
        _mv_regex("$A", r"^(query|body|params|headers|cookies|nextUrl)$"),
    ]},
    # Next (route handler): await request.json() / request.formData()
    {"patterns": [
        {"pattern": "$REQ.$M(...)"},
        _mv_regex("$REQ", r"^(req|request)$"),
        _mv_regex("$M", r"^(json|formData|text)$"),
    ]},
]


def _regra(rid: str, lang: str, sev: str, msg: str, fix: str, sinks: list[dict],
           sanitizers: tuple[str, ...] = (), cwe: str = "", fontes: list | None = None) -> dict:
    regra = {
        "id": rid,
        "mode": "taint",
        "languages": ["python"] if lang == "py" else ["javascript", "typescript"],
        "severity": sev,
        "message": msg,
        "metadata": {"fix": fix, "cwe": cwe, "source": "security-gate"},
        "pattern-sources": fontes or (_PY_FONTES if lang == "py" else _JS_FONTES),
        "pattern-sinks": sinks,
    }
    if sanitizers:
        regra["pattern-sanitizers"] = [{"pattern": s} for s in sanitizers]
    return regra


TAINT_RULES: list[dict] = [
    # ------------------------------ Python -------------------------------- #
    _regra("sg-taint-py-sqli", "py", "ERROR",
           "SQL injection: dado da requisição chega na consulta SQL montada como texto.",
           "Use parâmetros: cursor.execute(\"... WHERE id = %s\", (valor,)) ou o ORM.",
           [_sink("$C.execute($Q, ...)", "$C.executemany($Q, ...)", "$C.executescript($Q, ...)",
                  "$C.raw($Q, ...)", "sqlalchemy.text($Q, ...)", "text($Q, ...)", foco="$Q")],
           ("int(...)", "float(...)", "uuid.UUID(...)"), "CWE-89"),
    _regra("sg-taint-py-cmdi", "py", "ERROR",
           "Injeção de comando (command injection): dado da requisição chega no shell.",
           "Passe uma lista sem shell: subprocess.run([\"prog\", valor]); nunca shell=True com dado do usuário.",
           [_sink("os.system($X)", "os.popen($X, ...)", "subprocess.$F($X, ..., shell=True, ...)",
                  "commands.getoutput($X)", foco="$X")],
           ("shlex.quote(...)",), "CWE-78"),
    _regra("sg-taint-py-ssti", "py", "ERROR",
           "Template injection (SSTI): dado da requisição vira o próprio template.",
           "Use render_template(\"arquivo.html\", valor=valor): o dado vai como variável, não como template.",
           [_sink("flask.render_template_string($X, ...)", "render_template_string($X, ...)",
                  "jinja2.Template($X, ...)", "Template($X, ...)",
                  "$ENV.from_string($X, ...)", foco="$X")],
           cwe="CWE-1336"),
    _regra("sg-taint-py-path", "py", "ERROR",
           "Path traversal: dado da requisição decide o caminho do arquivo aberto (../../etc/passwd).",
           "Use send_from_directory(PASTA, nome) ou secure_filename(nome) antes de montar o caminho.",
           [_sink("open($P, ...)", "io.open($P, ...)", "flask.send_file($P, ...)", "send_file($P, ...)",
                  "os.remove($P)", "os.unlink($P)", "shutil.rmtree($P, ...)", foco="$P",
                  # arquivo em memória (BytesIO) não é caminho: send_file(io.BytesIO(dados))
                  extra=({"pattern-not": "$F(io.BytesIO(...), ...)"},
                         {"pattern-not-inside": "$P = io.BytesIO(...)\n...\n"})),
            # ... mas a mesma variável pode receber um caminho depois
            _sink("open($P, ...)", "io.open($P, ...)", "flask.send_file($P, ...)",
                  "send_file($P, ...)", foco="$P",
                  extra=({"pattern-inside": "$P = io.BytesIO(...)\n...\n$P = $NOVO\n...\n"},
                         _mv_regex("$NOVO", r"^(?!(\w+\.)?BytesIO\()")))],
           ("werkzeug.utils.secure_filename(...)", "secure_filename(...)", "os.path.basename(...)"),
           "CWE-22"),
    _regra("sg-taint-py-xlsx-path", "py", "WARNING",
           "Path traversal: dado da requisição decide qual planilha do servidor é aberta.",
           "Use secure_filename(nome) dentro de uma pasta fixa, ou abra o arquivo enviado: "
           "load_workbook(request.files[\"f\"]).",
           [_sink("openpyxl.load_workbook($P, ...)", foco="$P",
                  extra=({"pattern-not": "$F(io.BytesIO(...), ...)"},))],
           ("werkzeug.utils.secure_filename(...)", "secure_filename(...)", "os.path.basename(...)",
            "io.BytesIO(...)"),
           "CWE-22", fontes=_PY_FONTES_TEXTO),
    _regra("sg-taint-py-ssrf", "py", "WARNING",
           "SSRF: dado da requisição decide a URL que o servidor acessa.",
           "Não aceite a URL inteira do usuário: use uma lista de domínios permitidos e bloqueie IPs internos.",
           [_sink("requests.$M($U, ...)", "httpx.$M($U, ...)", foco="$U",
                  extra=(_mv_regex("$M", r"^(get|post|put|patch|delete|head|options)$"),)),
            _sink("urllib.request.urlopen($U, ...)", "urlopen($U, ...)", foco="$U")],
           cwe="CWE-918"),
    _regra("sg-taint-py-redirect", "py", "WARNING",
           "Open redirect: dado da requisição decide para onde o usuário é redirecionado.",
           "Redirecione só para rotas internas (url_for) ou confira o destino numa lista permitida.",
           [_sink("flask.redirect($U, ...)", "redirect($U, ...)", "HttpResponseRedirect($U, ...)",
                  foco="$U")],
           ("url_for(...)", "flask.url_for(...)"), "CWE-601"),
    _regra("sg-taint-py-eval", "py", "ERROR",
           "Execução de código (eval/exec): dado da requisição é executado como Python.",
           "Nunca rode eval/exec com dado do usuário; para números use int()/float(), para dados ast.literal_eval.",
           [_sink("eval($X, ...)", "exec($X, ...)", foco="$X")],
           ("int(...)", "float(...)", "ast.literal_eval(...)"), "CWE-95"),
    _regra("sg-taint-py-deserial", "py", "ERROR",
           "Desserialização insegura: dado da requisição chega em pickle/yaml.load.",
           "Use json.loads, ou yaml.safe_load; pickle só com dado que você mesmo gerou.",
           [_sink("pickle.loads($X, ...)", "pickle.load($X, ...)", "dill.loads($X, ...)",
                  "yaml.load($X, ...)", "yaml.unsafe_load($X, ...)",
                  nao=("yaml.load($X, Loader=yaml.SafeLoader, ...)", "yaml.load($X, Loader=SafeLoader, ...)"),
                  foco="$X")],
           cwe="CWE-502"),
    # ---------------------------- JavaScript ------------------------------ #
    _regra("sg-taint-js-sqli", "js", "ERROR",
           "SQL injection: dado da requisição chega na consulta SQL montada como texto.",
           "Use parâmetros: db.query(\"... WHERE id = $1\", [valor]) ou o query builder do ORM.",
           [_sink("$DB.query($Q, ...)", "$DB.raw($Q, ...)", "$DB.execute($Q, ...)",
                  "$DB.whereRaw($Q, ...)", "$DB.$queryRawUnsafe($Q, ...)",
                  "$DB.$executeRawUnsafe($Q, ...)", "$DB.unsafe($Q, ...)", foco="$Q")],
           ("parseInt(...)", "Number(...)", "parseFloat(...)"), "CWE-89"),
    _regra("sg-taint-js-cmdi", "js", "ERROR",
           "Injeção de comando (command injection): dado da requisição chega no shell.",
           "Use execFile/spawn com lista de argumentos (sem shell); nunca exec() com dado do usuário.",
           [_sink("$CP.exec($X, ...)", "$CP.execSync($X, ...)", foco="$X",
                  extra=(_mv_regex("$CP", r"(?i)child_?process|^cp$"),)),
            _sink("exec($X, ...)", "execSync($X, ...)", foco="$X")],
           cwe="CWE-78"),
    _regra("sg-taint-js-path", "js", "ERROR",
           "Path traversal: dado da requisição decide o caminho do arquivo (../../etc/passwd).",
           "Use path.basename(nome) e confira que o caminho final fica dentro da pasta permitida.",
           [_sink("$FS.$F($P, ...)", foco="$P",
                  extra=(_mv_regex("$FS", r"^(fs|fsp|fs\.promises|promises|fse)$"),
                         _mv_regex("$F", r"^(readFile|readFileSync|createReadStream|writeFile|"
                                         r"writeFileSync|appendFile|unlink|unlinkSync|rm|rmSync)$"))),
            _sink("$RES.sendFile($P, ...)", "$RES.download($P, ...)", foco="$P",
                  nao=("$RES.sendFile($P, {..., root: $R, ...}, ...)",))],
           ("path.basename(...)",), "CWE-22"),
    _regra("sg-taint-js-ssrf", "js", "WARNING",
           "SSRF: dado da requisição decide a URL que o servidor acessa.",
           "Não aceite a URL inteira do usuário: use uma lista de domínios permitidos e bloqueie IPs internos.",
           [_sink("fetch($U, ...)", "axios($U, ...)", "got($U, ...)", "axios.$M($U, ...)",
                  "got.$M($U, ...)", "http.get($U, ...)", "https.get($U, ...)",
                  "needle.$M($U, ...)", "needle($M, $U, ...)", "request($U, ...)",
                  "request.$M($U, ...)", "superagent.$M($U, ...)", foco="$U")],
           cwe="CWE-918"),
    _regra("sg-taint-js-redirect", "js", "WARNING",
           "Open redirect: dado da requisição decide para onde o usuário é redirecionado.",
           "Redirecione só para caminhos internos (começando com /, sem //) ou para uma lista permitida.",
           [_sink("$RES.redirect($U)", "$RES.redirect($C, $U)", "redirect($U)",
                  "NextResponse.redirect($U, ...)", foco="$U")],
           cwe="CWE-601"),
    _regra("sg-taint-js-eval", "js", "ERROR",
           "Execução de código (eval): dado da requisição é executado como JavaScript.",
           "Nunca use eval/new Function/vm com dado do usuário; para dados use JSON.parse.",
           [_sink("eval($X)", "new Function(..., $X)", "Function(..., $X)", "setTimeout($X, ...)",
                  "setInterval($X, ...)", "vm.runInNewContext($X, ...)", "vm.runInThisContext($X, ...)",
                  "vm.runInContext($X, ...)", foco="$X")],
           ("parseInt(...)", "Number(...)", "JSON.parse(...)"), "CWE-95"),
    _regra("sg-taint-js-xss", "js", "WARNING",
           "XSS refletido: dado da requisição volta na resposta HTML sem escapar.",
           "Responda com res.json(...) ou escape o texto (escape-html) antes de res.send.",
           [_sink("$RES.send($X)", "$RES.write($X, ...)", "$RES.end($X, ...)", foco="$X",
                  extra=(_mv_regex("$RES", r"^(res|response|reply)$"),))],
           ("escape(...)", "escapeHtml(...)", "he.encode(...)", "DOMPurify.sanitize(...)",
            "encodeURIComponent(...)", "parseInt(...)", "Number(...)"), "CWE-79"),
    _regra("sg-taint-js-nosqli", "js", "WARNING",
           "NoSQL injection: dado da requisição vai direto no filtro do Mongo ({\"$ne\": null} passa o login).",
           "Converta para texto antes (String(valor)) ou use express-mongo-sanitize.",
           [_sink("$M.$F($Q, ...)", foco="$Q",
                  extra=(_mv_regex("$M", r"^([A-Z]\w*|\w*[cC]ollection\w*|db\.\w+)$"),
                         _mv_regex("$F", r"^(find|findOne|findOneAndUpdate|findOneAndDelete|"
                                         r"updateOne|updateMany|deleteOne|deleteMany|"
                                         r"countDocuments|where)$")))],
           ("String(...)", "mongoSanitize(...)", "sanitize(...)"), "CWE-943"),
    _regra("sg-taint-js-postgrest", "js", "WARNING",
           "Injeção no filtro do Supabase: dado da requisição montado no texto do .or()/.filter().",
           "Use os filtros separados (.eq(\"coluna\", valor)) em vez de montar o texto do .or().",
           [_sink("$Q.or($F, ...)", "$Q.filter($C, $OP, $F)", foco="$F")],
           cwe="CWE-943"),
]

TAINT_RULE_IDS = {r["id"] for r in TAINT_RULES}
TAINT_CWE = {r["id"]: r["metadata"]["cwe"] for r in TAINT_RULES}


def _cwe_normalizada(valor) -> str:
    """'CWE-89: Improper...', ['CWE-89: ...'], 89 ou '89' -> 'CWE-89' ('' se não der)."""
    if isinstance(valor, (list, tuple)):
        valor = valor[0] if valor else ""
    texto = str(valor).strip()
    if texto.isdigit():
        return f"CWE-{int(texto)}"
    m = re.match(r"(?i)CWE-0*(\d+)", texto)
    return f"CWE-{m.group(1)}" if m else ""


def _owasp_normalizada(valor) -> str:
    """'A03:2021 - Injection' (ou lista com várias edições) -> 'A03:2021'."""
    itens = valor if isinstance(valor, (list, tuple)) else [valor]
    for item in itens:
        m = re.match(r"\s*(A\d{2}):2021\b", str(item))
        if m:
            return f"{m.group(1)}:2021"
    return ""


def classificar(f: Finding) -> None:
    """Preenche CWE e OWASP Top 10 2021 do achado, quando dá para saber."""
    if not f.cwe:
        if f.tool == "custom" and f.rule in RULE_CWE:
            f.cwe = RULE_CWE[f.rule][0]
        elif f.rule in TAINT_CWE:
            f.cwe = TAINT_CWE[f.rule]
        elif f.tool == "gitleaks":
            f.cwe = "CWE-798"
        elif f.package:
            f.cwe = "CWE-1395"  # dependência com vulnerabilidade conhecida
    if not f.owasp:
        if f.tool == "custom" and f.rule in RULE_CWE:
            f.owasp = RULE_CWE[f.rule][1]
        elif f.package:
            f.owasp = "A06:2021"
        else:
            f.owasp = CWE_OWASP.get(f.cwe, "")


def classificacao_texto(f: Finding) -> str:
    """'CWE-89 · OWASP A03:2021 Injection' (partes que existirem)."""
    partes = [f.cwe] if f.cwe else []
    if f.owasp:
        partes.append(f"OWASP {f.owasp} {OWASP_2021.get(f.owasp, '')}".rstrip())
    return " · ".join(partes)


def cwe_url(cwe: str) -> str:
    m = re.fullmatch(r"CWE-(\d+)", cwe or "")
    return f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html" if m else ""


def semgrep_taint_yaml() -> str:
    """Arquivo de regras pronto para o semgrep (JSON é YAML válido)."""
    return json.dumps({"rules": TAINT_RULES}, ensure_ascii=False, indent=1)


# O "--config auto" só funciona com a telemetria do semgrep ligada. Quem desligou
# recebe estes pacotes fixos (baixados do registro sem enviar métricas).
SEMGREP_PACOTES = ("p/flask", "p/python", "p/javascript", "p/security-audit")


def _semgrep_sem_telemetria() -> bool:
    return os.environ.get("SEMGREP_SEND_METRICS", "").strip().lower() in ("off", "false", "0")


def _semgrep_regras() -> list[str]:
    if not _semgrep_sem_telemetria():
        return ["--config", "auto"]
    return ["--metrics", "off", *(x for p in SEMGREP_PACOTES for x in ("--config", p))]


def run_semgrep(ctx: ScanContext) -> list[Finding]:
    if ctx.changed is not None:
        alvos = ctx.changed_abs()
        if not alvos:
            raise ScannerSkip(T("nenhum arquivo mudou"))
    else:
        alvos = [ctx.root]
    cmd = ["semgrep", "scan", *_semgrep_regras(), "--json", "-q"]
    regras_taint = ""
    if ctx.semgrep_taint:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", prefix="sg_taint_", delete=False,
                                         encoding="utf-8") as fh:
            fh.write(semgrep_taint_yaml())
            regras_taint = fh.name
        cmd += ["--config", regras_taint]
    for d in ctx.excludes:
        cmd += ["--exclude", d]
    cmd += alvos
    try:
        cp = _run(cmd, ctx.timeout)
    finally:
        if regras_taint:
            with contextlib.suppress(OSError):
                os.unlink(regras_taint)
    return parse_semgrep_json(_json_do_scanner(cp))


def _semgrep_rule_id(check_id: str) -> str:
    """O semgrep põe o caminho do arquivo de regras no id: 'tmp.sg_taint_x.sg-taint-py-sqli'."""
    curto = check_id.rsplit(".", 1)[-1]
    return curto if curto in TAINT_RULE_IDS else check_id


def _semgrep_linha_comentada(r: dict) -> bool:
    """A linha que o semgrep apontou é comentário? (extra.lines; se vier vazio ou
    'requires login', lê a linha do próprio arquivo)."""
    caminho = str(r.get("path", ""))
    ext = Path(caminho).suffix.lower()
    linha = str((r.get("extra") or {}).get("lines") or "")
    if not linha.strip() or "requires login" in linha:
        n = (r.get("start") or {}).get("line", 0)
        try:
            linhas = Path(caminho).read_text(encoding="utf-8", errors="ignore").splitlines()
            linha = linhas[n - 1] if 0 < n <= len(linhas) else ""
        except OSError:
            return False
    primeira = linha.splitlines()[0] if linha.strip() else ""
    return bool(primeira) and _is_comment(primeira, ext)


def _pode_usar_lib_sh(caminho: str) -> bool:
    """O arquivo Python pode estar usando a biblioteca `sh` (comandos do sistema)?
    Só responde False com certeza: na dúvida (arquivo ilegível, erro de sintaxe,
    `import *`, importação dinâmica) devolve True e o achado continua."""
    try:
        arvore = ast.parse(Path(caminho).read_bytes())
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return True
    for no in ast.walk(arvore):
        if isinstance(no, ast.Import):
            if any("sh" in (a.asname, a.name.split(".")[0]) for a in no.names):
                return True
        elif isinstance(no, ast.ImportFrom):
            if (no.module or "").split(".")[0] == "sh":
                return True
            if any(a.name == "*" or "sh" in (a.name, a.asname) for a in no.names):
                return True
        elif isinstance(no, ast.Call):
            # __import__(...) e import_module(...): só o nome fixo de outro módulo descarta
            nome = getattr(no.func, "id", "") or getattr(no.func, "attr", "")
            if nome in ("__import__", "import_module"):
                alvo = no.args[0] if no.args else None
                if not (isinstance(alvo, ast.Constant) and isinstance(alvo.value, str)
                        and alvo.value.split(".")[0] != "sh"):
                    return True
    return False


def parse_semgrep_json(data: dict) -> list[Finding]:
    findings: list[Finding] = []
    mapa = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata") or {}
        # hash bcrypt é hash de senha, não credencial viva: num comentário é
        # exemplo/documentação. Segredo de verdade (api key, private key...) não passa aqui.
        if "bcrypt" in str(r.get("check_id", "")).lower() and _semgrep_linha_comentada(r):
            continue
        # as regras python.sh.* olham só o nome: uma variável `sh` qualquer (a aba de
        # uma planilha, por exemplo) era acusada como se fosse a biblioteca de comandos.
        if ".python.sh." in f".{r.get('check_id', '')}" and not _pode_usar_lib_sh(str(r.get("path", ""))):
            continue
        findings.append(Finding(
            tool="semgrep",
            severity=mapa.get(str(extra.get("severity", "INFO")).upper(), "LOW"),
            message=extra.get("message", "problema de segurança").strip(),
            file=r.get("path", ""),
            line=r.get("start", {}).get("line", 0),
            rule=_semgrep_rule_id(r.get("check_id", "")),
            fix=str(meta.get("fix", "")) if meta.get("source") == "security-gate" else "",
            cwe=_cwe_normalizada(meta.get("cwe", "")),
            owasp=_owasp_normalizada(meta.get("owasp", "")),
        ))
    return findings


# =========================================================================== #
# Supabase ao vivo: o que um visitante (chave anon) consegue ler de verdade
# =========================================================================== #
# Só LEITURA: GET nas tabelas e listagem dos buckets. Nunca grava, apaga ou
# altera nada. Do que volta, guarda só os nomes das colunas e a contagem de
# linhas — nenhum valor sai no relatório.
SUPABASE_LIVE_TIMEOUT = 15  # segundos por requisição
SUPABASE_MAX_TABELAS = 300

_SB_ENV_URL = re.compile(r"(?i)^(?:\w+_)?SUPABASE_URL$")
_SB_ENV_KEY = re.compile(r"(?i)^(?:\w+_)?SUPABASE_(?:ANON|PUBLISHABLE)_KEY$")
_SB_FROM = re.compile(r"""(\bstorage\s*)?\.\s*from_?\(\s*['"`]([\w.-]+)['"`]\s*\)""")
_SB_TABLE_PY = re.compile(r"""\.table\(\s*['"]([\w.-]+)['"]\s*\)""")
_SB_CREATE_TABLE = re.compile(r"""(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?"""
                              r"""(?:"?(\w+)"?\.)?"?(\w+)"?""")
_SB_BUCKET_SQL = re.compile(r"""(?i)insert\s+into\s+storage\.buckets\s*\([^)]*\)\s*values\s*"""
                            r"""\(\s*'([\w.-]+)'""")
# colunas que, se o visitante consegue ler, o problema é grave
_SB_COLUNA_SENSIVEL = re.compile(
    r"(?i)e?mail|senha|password|passwd|hash|token|secret|segredo|api_?key|cpf|cnpj|\brg\b"
    r"|phone|telefone|celular|whatsapp|endereco|address|cep|birth|nascimento|card|cartao"
    r"|salario|salary|ssn|iban|pix")


def supabase_env_do_projeto(root: str) -> tuple[str, str]:
    """Procura SUPABASE_URL e a chave anon/publishable nos .env do projeto."""
    url = chave = ""
    for p in sorted(Path(root).glob(".env*")):
        if not p.is_file():
            continue
        try:
            linhas = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for linha in linhas:
            nome, igual, valor = linha.strip().removeprefix("export ").partition("=")
            if not igual:
                continue
            nome, valor = nome.strip(), valor.strip().strip("'\"")
            if not url and _SB_ENV_URL.match(nome) and valor.startswith("http"):
                url = valor
            elif not chave and _SB_ENV_KEY.match(nome) and valor:
                chave = valor
    return url, chave


def supabase_tipo_chave(chave: str) -> str:
    """'anon', 'service_role', 'publishable', 'secret' ou '' (não reconhecida)."""
    if chave.startswith("sb_publishable_"):
        return "publishable"
    if chave.startswith("sb_secret_"):
        return "secret"
    return _jwt_role(chave) if chave.startswith("eyJ") else ""


def supabase_nomes_no_projeto(ctx: "ScanContext") -> tuple[set[str], set[str]]:
    """Tabelas e buckets que o código e as migrações SQL citam."""
    tabelas, buckets = set(), set()
    for p in _iter_project_files(ctx.root, ctx.excludes):
        ext = p.suffix.lower()
        if ext not in PY_EXT | JS_EXT | SQL_EXT:
            continue
        try:
            texto = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if ext in SQL_EXT:
            for schema, nome in _SB_CREATE_TABLE.findall(texto):
                if (schema or "public").lower() == "public":
                    tabelas.add(nome)
            buckets.update(_SB_BUCKET_SQL.findall(texto))
            continue
        for storage, nome in _SB_FROM.findall(texto):
            (buckets if storage else tabelas).add(nome)
        if ext in PY_EXT:
            tabelas.update(_SB_TABLE_PY.findall(texto))
    return tabelas, buckets


def _supabase_http(metodo: str, url: str, chave: str, corpo: dict | None = None,
                   extra: dict | None = None) -> tuple[int, dict, object]:
    """Uma requisição à API do Supabase. Devolve (status, cabeçalhos, json ou None)."""
    import urllib.error
    import urllib.request

    cab = {"apikey": chave, "Accept": "application/json", "User-Agent": "security-gate"}
    if chave.startswith("eyJ"):
        cab["Authorization"] = f"Bearer {chave}"
    dados = None
    if corpo is not None:
        dados = json.dumps(corpo).encode()
        cab["Content-Type"] = "application/json"
    cab.update(extra or {})
    req = urllib.request.Request(url, data=dados, headers=cab, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=SUPABASE_LIVE_TIMEOUT) as r:  # noqa: S310
            status, headers, bruto = r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        status, headers, bruto = e.code, dict(e.headers or {}), e.read() or b""
    try:
        return status, headers, json.loads(bruto) if bruto else None
    except ValueError:
        return status, headers, None


def _supabase_total(headers: dict, linhas: list) -> int:
    """Content-Range: 0-2/57 -> 57 (o total que o visitante enxerga)."""
    faixa = next((v for k, v in headers.items() if k.lower() == "content-range"), "")
    total = faixa.rsplit("/", 1)[-1]
    return int(total) if total.isdigit() else len(linhas)


def run_supabase_live(ctx: "ScanContext") -> list[Finding]:
    url, chave = ctx.supabase_url.rstrip("/"), ctx.supabase_key
    if not url or not chave:
        raise ScannerSkip(T("falta SUPABASE_URL ou a chave anon (veja --supabase-url / SUPABASE_ANON_KEY)"))
    if not (url.startswith("https://") or re.match(r"http://(localhost|127\.0\.0\.1)(:\d+)?$", url)):
        raise ScannerError(T("URL do Supabase precisa ser https:// (recebi {url})", url=url))
    tipo = supabase_tipo_chave(chave)
    if tipo in ("service_role", "secret"):
        raise ScannerError(T("essa é a chave secreta (service_role), que passa por cima do RLS: "
                             "o teste não vale nada com ela. Use a chave anon/publishable."))

    tabelas, buckets = supabase_nomes_no_projeto(ctx)
    # o próprio Supabase lista as tabelas expostas (quando deixa)
    status, _, spec = _supabase_http("GET", f"{url}/rest/v1/", chave)
    if status == 200 and isinstance(spec, dict):
        for caminho in (spec.get("paths") or {}):
            nome = caminho.strip("/")
            if nome and not nome.startswith("rpc/") and "/" not in nome:
                tabelas.add(nome)
    elif status in (401, 403) and ("api key" in json.dumps(spec).lower()
                                   or tipo not in ("anon", "publishable")):
        # chave errada: sem isto tudo pareceria "bloqueado" e o gate passaria à toa
        raise ScannerError(T("o Supabase recusou a chave (HTTP {status}): confira a chave anon "
                             "e se ela é deste projeto ({url})", status=status, url=url))
    status_b, _, lista = _supabase_http("GET", f"{url}/storage/v1/bucket", chave)
    if status_b == 200 and isinstance(lista, list):
        buckets.update(str(b.get("id") or b.get("name")) for b in lista if isinstance(b, dict))

    if not tabelas and not buckets:
        raise ScannerSkip(T("nenhuma tabela ou bucket encontrado (nem no código, nem na API)"))

    achados: list[Finding] = []
    for tabela in sorted(tabelas)[:SUPABASE_MAX_TABELAS]:
        if tabela in ctx.supabase_public:
            continue
        status, headers, linhas = _supabase_http(
            "GET", f"{url}/rest/v1/{quote(tabela)}?select=*&limit=3", chave,
            extra={"Prefer": "count=exact"})
        if status != 200 or not isinstance(linhas, list) or not linhas:
            continue  # bloqueado pelo RLS, vazio para o visitante, ou não existe
        colunas = sorted({c for linha in linhas if isinstance(linha, dict) for c in linha})
        sensiveis = [c for c in colunas if _SB_COLUNA_SENSIVEL.search(c)]
        total = _supabase_total(headers, linhas)
        msg = M("Qualquer visitante (chave anon) lê a tabela '{tabela}': {total} linha(s) "
                "visíveis, colunas: {colunas}", tabela=tabela, total=total,
                colunas=", ".join(colunas[:12]) + ("..." if len(colunas) > 12 else ""))
        if sensiveis:
            msg += M(". Inclui dados sensíveis: {colunas}", colunas=", ".join(sensiveis[:6]))
        achados.append(Finding(
            tool="supabase-live", severity="CRITICAL" if sensiveis else "HIGH", message=msg,
            file=f"(supabase) tabela {tabela}", rule="SG051",
            fix=M("Ligue o RLS (alter table {tabela} enable row level security) e crie policies "
                  "só para quem pode ler (ex: using (auth.uid() = user_id)). Se a tabela é "
                  "pública de propósito, ponha em [supabase] public_tables no security_gate.toml.",
                  tabela=tabela),
        ))
    for bucket in sorted(b for b in buckets if b and b not in ctx.supabase_public):
        status, _, arquivos = _supabase_http(
            "POST", f"{url}/storage/v1/object/list/{quote(bucket)}", chave,
            corpo={"prefix": "", "limit": 5, "offset": 0})
        if status != 200 or not isinstance(arquivos, list) or not arquivos:
            continue
        achados.append(Finding(
            tool="supabase-live", severity="MEDIUM",
            message=M("Qualquer visitante (chave anon) lista os arquivos do bucket '{bucket}'",
                      bucket=bucket),
            file=f"(supabase) bucket {bucket}", rule="SG052",
            fix=("Restrinja a policy de select em storage.objects (ex: só o dono: "
                 "(storage.foldername(name))[1] = auth.uid()::text). Se o bucket é público "
                 "de propósito, ponha em [supabase] public_buckets no security_gate.toml."),
        ))
    return achados


# nome -> (binário no PATH ou None se embutido, função runner)
SCANNERS: dict[str, tuple[str | None, Callable[[ScanContext], list[Finding]]]] = {
    "custom": (None, run_custom),
    "bandit": ("bandit", run_bandit),
    "pip-audit": ("pip-audit", run_pip_audit),
    "osv-scanner": ("osv-scanner", run_osv),
    "gitleaks": ("gitleaks", run_gitleaks),
    "semgrep": ("semgrep", run_semgrep),
}


# =========================================================================== #
# Git: arquivos alterados (modo --changed)
# =========================================================================== #
def git_changed_files(root: str, ref: str, excludes: list[str]) -> list[str]:
    """Arquivos alterados em relação a REF + arquivos novos não rastreados."""
    if not tool_available("git"):
        raise GateError(T("o modo --changed precisa do git instalado."))
    base = ["git", "-c", "core.quotePath=false", "-C", root]
    ok = _run(base + ["rev-parse", "--is-inside-work-tree"], 60)
    if ok.returncode != 0 or ok.stdout.strip() != "true":
        raise GateError(T("'{pasta}' não é um repositório git (rode 'git init' "
                          "ou use sem --changed).", pasta=root))
    diff = _run(base + ["diff", "--name-only", "--relative", ref], 60)
    if diff.returncode != 0:
        if ref == "HEAD":
            # repositório sem nenhum commit ainda: tudo é novo
            diff = _run(base + ["ls-files", "--cached", "--others", "--exclude-standard"], 60)
        else:
            raise GateError(T("referência git inválida: '{ref}'.", ref=ref))
    novos = _run(base + ["ls-files", "--others", "--exclude-standard"], 60)
    nomes = set()
    for bruta in (diff.stdout + "\n" + novos.stdout).splitlines():
        linha = _posix(bruta.strip())
        if not linha or _in_excluded(linha, excludes):
            continue
        if (Path(root) / linha).is_file():   # ignora arquivos apagados
            nomes.add(linha)
    return sorted(nomes)


# =========================================================================== #
# Exceções no código (# gate: ignore) e baseline
# =========================================================================== #
INLINE_RE = re.compile(r"gate:\s*ignore\b(.*)", re.IGNORECASE)
COMMENT_STARTS = ("#", "//", "<!--", "/*", "*", "{#", "--")


# Validade das exceções:  # gate: ignore SG001 until=2027-03-01 owner=vitor (motivo)
# Depois da data a exceção deixa de valer e o achado volta a contar (e a reprovar).
_OPCOES_EXCECAO = {"until": "until", "expires": "until", "owner": "owner"}
VENCE_EM_BREVE_DIAS = 30


def _hoje() -> date:
    return date.today()


def _separa_opcoes(tokens) -> tuple[set[str], dict[str, str]]:
    """Separa as regras ('SG001') das opções ('until=...', 'owner=...')."""
    regras, opcoes = set(), {}
    for t in tokens:
        chave, sep, valor = t.partition("=")
        if sep and valor and chave.lower() in _OPCOES_EXCECAO:
            opcoes[_OPCOES_EXCECAO[chave.lower()]] = valor
        else:
            regras.add(t)
    return regras, opcoes


def _parse_inline_completo(texto: str) -> tuple[set[str], dict[str, str]] | None:
    """Como _parse_inline, mas devolve também as opções (until, owner)."""
    m = INLINE_RE.search(texto)
    if not m:
        return None
    resto = re.split(r"\(|--|—|-->|\*/|#}", m.group(1), maxsplit=1)[0]
    return _separa_opcoes(t for t in re.split(r"[\s,]+", resto.strip()) if t)


def _parse_inline(texto: str) -> set[str] | None:
    """
    Devolve None se a linha não tem 'gate: ignore'.
    Devolve set() se ignora tudo, ou {'SG001', ...} se só algumas regras.
    O motivo pode vir depois de '(' ou '--':  # gate: ignore SG001 (é teste)
    """
    p = _parse_inline_completo(texto)
    return None if p is None else p[0]


def _estado_validade(ate) -> tuple[str, str]:
    """
    ('', '') se a exceção não tem validade. Senão (estado, data em AAAA-MM-DD):
    'ok', 'vencendo' (vence em até VENCE_EM_BREVE_DIAS), 'vencida' ou 'invalida'.
    """
    if ate is None or ate == "":
        return "", ""
    if isinstance(ate, datetime):
        ate = ate.date()
    if not isinstance(ate, date):
        try:
            ate = date.fromisoformat(str(ate).strip())
        except ValueError:
            return "invalida", str(ate)
    dias = (ate - _hoje()).days
    if dias < 0:
        return "vencida", ate.isoformat()
    return ("vencendo" if dias <= VENCE_EM_BREVE_DIAS else "ok"), ate.isoformat()


def _excecao_vale(f: Finding, opcoes: dict, onde: str, regras: str, avisos: list | None) -> bool:
    """
    Confere a validade de uma exceção que bateu com o achado. Exceção vencida ou
    com data inválida NÃO vale: o achado fica, marcado com o motivo.
    """
    estado, data = _estado_validade(opcoes.get("until"))
    if estado in ("vencida", "invalida"):
        f.message += (M(" [exceção vencida em {data}]", data=data) if estado == "vencida"
                      else M(" [exceção com data inválida: {data}]", data=data))
    if estado in ("vencida", "invalida", "vencendo") and avisos is not None:
        aviso = {"estado": estado, "onde": onde, "regras": regras, "ate": data,
                 "responsavel": str(opcoes.get("owner") or "")}
        if aviso not in avisos:
            avisos.append(aviso)
    return estado not in ("vencida", "invalida")


def apply_inline_ignores(findings: list[Finding], cache: LineCache,
                         avisos: list | None = None) -> tuple[list[Finding], int]:
    mantidos, removidos = [], 0
    for f in findings:
        achado, linha_com = None, 0
        if f.file and f.line and not f.file.startswith("("):
            achado, linha_com = _parse_inline_completo(cache.line(f.file, f.line)), f.line
            if achado is None and f.line > 1:
                anterior = cache.line(f.file, f.line - 1)
                if anterior.lstrip().startswith(COMMENT_STARTS):
                    achado, linha_com = _parse_inline_completo(anterior), f.line - 1
        if achado is not None:
            regras, opcoes = achado
            if (not regras or f.rule in regras) and _excecao_vale(
                    f, opcoes, f"{f.file}:{linha_com}", ", ".join(sorted(regras)) or "*", avisos):
                removidos += 1
                continue
        mantidos.append(f)
    return mantidos, removidos


def fingerprint(f: Finding, cache: LineCache) -> str:
    """
    Identidade estável de um achado: NÃO usa o número da linha (que muda
    quando você acrescenta código acima), e sim o conteúdo da linha.
    """
    conteudo = ""
    if f.file and f.line and not f.file.startswith("(") and not f.package:
        conteudo = " ".join(cache.line(f.file, f.line).split())
    base = f"{f.tool}|{f.rule}|{f.file}|{conteudo or f.message}"
    return hashlib.sha1(base.encode("utf-8")).hexdigest()[:16]


def save_baseline(path: str, findings: list[Finding], cache: LineCache) -> None:
    dados = {
        "versao_gate": __version__,
        "criado_em": datetime.now().isoformat(timespec="seconds"),
        "explicacao": T("Problemas que já existiam quando o baseline foi criado. "
                        "Eles não reprovam o gate; só problemas novos reprovam."),
        "total": len(findings),
        "achados": [{"fingerprint": fingerprint(f, cache), "tool": f.tool, "rule": f.rule,
                     "severity": f.severity, "file": f.file, "line": f.line,
                     "message": f.message} for f in findings],
    }
    Path(path).write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")


def load_baseline(path: str) -> Counter:
    dados = json.loads(Path(path).read_text(encoding="utf-8"))
    return Counter(a["fingerprint"] for a in dados.get("achados", []))


def apply_baseline(findings: list[Finding], baseline: Counter,
                   cache: LineCache) -> tuple[list[Finding], int, int]:
    """Retorna (novos, quantos_ja_existiam, quantos_do_baseline_sumiram)."""
    restante = Counter(baseline)
    novos, antigos = [], 0
    for f in findings:
        fp = fingerprint(f, cache)
        if restante[fp] > 0:
            restante[fp] -= 1
            antigos += 1
        else:
            novos.append(f)
    resolvidos = sum(v for v in restante.values() if v > 0)
    return novos, antigos, resolvidos


# =========================================================================== #
# Núcleo do gate
# =========================================================================== #
@dataclass
class GateResult:
    findings: list[Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    ignored_count: int = 0        # removidos pela lista ignore (.toml / --ignore)
    inline_ignored: int = 0       # removidos por "# gate: ignore" no código
    # exceções com validade que pedem atenção: vencidas, com data inválida ou vencendo
    excecoes_avisos: list = field(default_factory=list)
    exploracao: dict = field(default_factory=dict)  # KEV/EPSS: consultado, quantos, avisos
    gitignored_count: int = 0     # em arquivos que o .gitignore ignora
    baseline_count: int = 0       # já existiam (baseline)
    baseline_resolved: int = 0    # estavam no baseline e sumiram
    baseline_file: str = ""
    changed_info: str = ""        # descrição do modo --changed
    strict: bool = False
    strict_failed: bool = False
    timings: dict = field(default_factory=dict)
    total_seconds: float = 0.0
    passed: bool = True
    nada_rodou: bool = False      # nenhum scanner terminou: nada foi conferido
    target: str = ""
    fail_on: list[str] = field(default_factory=list)
    timestamp: str = ""

    def incompleto(self) -> bool:
        """Nada reprovou, mas faltou conferir algo: não pode parecer aprovado."""
        return self.passed and (bool(self.failed) or self.nada_rodou)


def apply_policy(findings: list[Finding], fail_on: list[str]) -> bool:
    """True se PASSOU (nenhum achado nas severidades que reprovam)."""
    gatilho = {s.upper() for s in fail_on}
    return not any(f.severity.upper() in gatilho for f in findings)


def dedupe(findings: list[Finding]) -> list[Finding]:
    vistos, unicos = set(), []
    for f in findings:
        chave = (f.tool, f.file, f.line, f.message)
        if chave not in vistos:
            vistos.add(chave)
            unicos.append(f)
    return unicos


# Categorias de problema: achados de scanners diferentes na MESMA linha e na
# MESMA categoria são o mesmo problema e viram um só item no relatório.
ISSUE_CATEGORIES = [
    ("sql-injection", re.compile(r"(?i)\bsql\b|\bB608\b|\bSG004\b")),
    ("flask-debug", re.compile(r"(?i)debug\s*=\s*True|debug-enabled|\bB201\b|\bSG001\b")),
    ("tls-verify", re.compile(r"(?i)verify\s*=\s*False|cert\w*[ -](validation|verification|check)"
                              r"|\bB501\b|\bSG009\b")),
    ("ssti", re.compile(r"(?i)render_template_string|render-template-string|template.injection"
                        r"|\bSG00[56]\b")),
    ("shell-injection", re.compile(r"(?i)shell\s*=\s*True|subprocess|os\.system|command.injection"
                                   r"|\bB60[2-7]\b|\bSG016\b")),
    ("code-eval", re.compile(r"(?i)\beval\b|\bexec\b|\bB307\b|\bB102\b|\bSG017\b|\bSG034\b")),
    ("deserialization", re.compile(r"(?i)pickle|yaml\.load|unsafe.?load|\bB30[1-3]\b|\bB506\b"
                                   r"|\bSG018\b")),
    ("jwt-verify", re.compile(r"(?i)verify_signature|unverified.?jwt|jwt.?none|\bSG019\b")),
    ("open-redirect", re.compile(r"(?i)open.?redirect|\bSG020\b|\bSG039\b")),
    ("token-storage", re.compile(r"(?i)localStorage|sessionStorage|\bSG035\b")),
    ("xss", re.compile(r"(?i)\bxss\b|cross.site.scripting|innerHTML|dangerouslySetInnerHTML"
                       r"|v-html|\bSG010\b|\bSG033\b")),
    ("postmessage", re.compile(r"(?i)postMessage|event\.origin|\bSG03[67]\b")),
    ("sri", re.compile(r"(?i)\bintegrity\b|subresource|\bSG038\b")),
    ("csrf", re.compile(r"(?i)\bcsrf\b|\bSG028\b")),
    ("container-root", re.compile(r"(?i)missing-user|last-user-is-root|\bSG042\b")),
    ("gha-pr-target", re.compile(r"(?i)pull.request.target|\bSG047\b")),
    ("gha-injection", re.compile(r"(?i)run-shell-injection|github-script-injection"
                                 r"|\bSG048\b")),
    ("unpinned-action", re.compile(r"(?i)third-party-action-not-pinned|\bSG049\b")),
    ("ssrf", re.compile(r"(?i)\bssrf\b|server.side.request.forgery")),
    ("nosql-injection", re.compile(r"(?i)nosql")),
    ("bind-all", re.compile(r"(?i)binding to all interfaces|0\.0\.0\.0|bad.host|\bB104\b")),
    ("path-traversal", re.compile(r"(?i)path.?traversal|secure_filename|\bSG02[12]\b")),
    ("hardcoded-secret", re.compile(r"(?i)secret|password|api.?key|private.?key|\bjwt\b|token"
                                    r"|\bB10[5-7]\b|\bSG00[23]\b|\bSG01[13]\b|\bSG043\b")),
]


def issue_category(f: Finding) -> str:
    texto = f"{f.rule} {f.message}"
    return next((nome for nome, rx in ISSUE_CATEGORIES if rx.search(texto)), "")


def _primary_rank(f: Finding):
    """Quem representa o grupo: o mais grave; no empate, o que tem dica de correção."""
    ordem = list(SCANNERS)
    return (-f.sev_rank(), 0 if f.fix else 1,
            ordem.index(f.tool) if f.tool in ordem else len(ordem))


def _pkg_key(nome: str) -> str:
    return re.sub(r"[-_.]+", "-", nome).lower()


def _merge(membros: list[Finding]) -> Finding:
    membros = sorted(membros, key=_primary_rank)
    principal, outros = membros[0], membros[1:]
    principal.also = [*principal.also, *outros]
    if not principal.fix:
        principal.fix = next((m.fix for m in outros if m.fix), "")
    versoes = [m.fix_version for m in membros if m.fix_version]
    if versoes:
        principal.fix_version = max(versoes, key=_ver_key)
    if not principal.line:
        principal.line = next((m.line for m in outros if m.line), 0)
    if not principal.cwe:
        principal.cwe = next((m.cwe for m in outros if m.cwe), "")
    if not principal.owasp:
        principal.owasp = next((m.owasp for m in outros if m.owasp), "")
    principal.kev = any(m.kev for m in membros)
    principal.epss_high = any(m.epss_high for m in membros)
    notas = [(m.epss, m.epss_percentile) for m in membros if m.epss is not None]
    if notas:
        principal.epss, principal.epss_percentile = max(notas)
    if not principal.original_severity:
        principal.original_severity = next((m.original_severity for m in outros
                                            if m.original_severity), "")
    return principal


def _group_dependencies(findings: list[Finding]) -> list[Finding]:
    """
    pip-audit e osv-scanner costumam apontar a MESMA vulnerabilidade com ids
    diferentes (PYSEC-... x GHSA-...). Se o pacote é o mesmo e algum id/apelido
    (CVE, GHSA, PYSEC) bate, vira um item só.
    """
    grupos: list[tuple[str, set[str], list[Finding]]] = []
    ordem: list[object] = []
    for f in findings:
        if not (f.package and f.aliases):
            ordem.append(f)
            continue
        pkg, ids = _pkg_key(f.package), {a.upper() for a in f.aliases}
        ligados = [g for g in grupos if g[0] == pkg and g[1] & ids]
        if not ligados:
            novo = (pkg, ids, [f])
            grupos.append(novo)
            ordem.append(novo)
            continue
        alvo = ligados[0]
        alvo[1].update(ids)
        alvo[2].append(f)
        for g in ligados[1:]:  # f ligou dois grupos: junta tudo no primeiro
            alvo[1].update(g[1])
            alvo[2].extend(g[2])
            grupos = [x for x in grupos if x is not g]
            ordem = [x for x in ordem if x is not g]
    resultado = []
    for item in ordem:
        if isinstance(item, Finding):
            resultado.append(item)
        else:
            membros = item[2]
            resultado.append(membros[0] if len(membros) == 1 else _merge(membros))
    return resultado


def group_findings(findings: list[Finding]) -> list[Finding]:
    """
    Junta o mesmo problema apontado por scanners diferentes: no código (mesmo
    arquivo, linha e categoria) e nas dependências (mesmo pacote e vulnerabilidade).
    O item que fica guarda os outros em .also; a gravidade é a maior.
    """
    findings = _group_dependencies(findings)
    grupos: dict[tuple, list[Finding]] = {}
    saida: list[Finding | tuple] = []
    for f in findings:
        cat = issue_category(f) if f.file and f.line else ""
        if not cat:
            saida.append(f)
            continue
        chave = (f.file, f.line, cat)
        if chave not in grupos:
            grupos[chave] = []
            saida.append(chave)
        grupos[chave].append(f)

    resultado = []
    for item in saida:
        if isinstance(item, Finding):
            resultado.append(item)
            continue
        membros = sorted(grupos[item], key=_primary_rank)
        if len({m.tool for m in membros}) < 2:
            resultado.extend(membros)  # só um scanner: nada a juntar
            continue
        resultado.append(_merge(membros))
    return resultado


def flatten_findings(findings: list[Finding]) -> list[Finding]:
    """Desfaz o agrupamento (um item por scanner), para SARIF e afins."""
    plano = []
    for f in findings:
        plano.append(f)
        plano.extend(flatten_findings(f.also))
    return plano


def also_text(f: Finding) -> str:
    """'bandit B608, semgrep formatted-sql-query' (nome curto da regra)."""
    nomes = (f"{o.tool} {o.rule.rsplit('.', 1)[-1]}".strip() for o in f.also)
    return ", ".join(dict.fromkeys(nomes))  # sem repetir, na ordem


def _item_de_excecao(item) -> tuple[str, dict]:
    """
    Item da lista ignore -> ("REGRA[:arquivo[:linha]]", opções). Aceita:
      "SG001:app.py"                                    texto simples
      "SG001:app.py until=2027-03-01 owner=vitor"       texto com validade
      { rule = "SG001:app.py", until = 2027-03-01, owner = "vitor", reason = "..." }
    """
    if isinstance(item, dict):
        opcoes = {k: item[k] for k in ("until", "owner") if item.get(k) not in (None, "")}
        if "expires" in item and "until" not in opcoes:
            opcoes["until"] = item["expires"]
        return str(item.get("rule", "")).strip(), opcoes
    tokens = str(item).split()
    if not tokens:
        return "", {}
    _, opcoes = _separa_opcoes(tokens[1:])
    return tokens[0], opcoes


def apply_ignore(findings: list[Finding], ignore: list,
                 avisos: list | None = None) -> tuple[list[Finding], int]:
    """
    Remove falsos alarmes da lista ignore. Cada item pode ser:
      "B101"                  -> ignora essa regra em todo lugar
      "SG001:app.py"          -> ignora essa regra só nesse arquivo
      "SG001:app.py:12"       -> ignora essa regra só nessa linha
    Com validade (until=AAAA-MM-DD), depois da data a exceção deixa de valer.
    """
    if not ignore:
        return findings, 0
    regras = []
    for item in ignore:
        texto, opcoes = _item_de_excecao(item)
        if not texto:
            continue
        partes = texto.split(":")
        regra = partes[0].strip()
        arq = _posix(partes[1].strip()) if len(partes) > 1 else ""
        lin = int(partes[2]) if len(partes) > 2 and partes[2].strip().isdigit() else 0
        regras.append((regra, arq, lin, opcoes, texto))
    mantidos, removidos = [], 0
    for f in findings:
        arq_f = _posix(f.file)
        bate = [
            (opcoes, texto) for regra, arq, lin, opcoes, texto in regras
            if f.rule == regra and (not arq or arq_f.endswith(arq)) and (not lin or f.line == lin)
        ]
        # vale se ALGUMA exceção que bate ainda está no prazo
        onde = T("lista ignore (security_gate.toml / --ignore)")
        if bate and any([_excecao_vale(f, o, onde, t, avisos) for o, t in bate]):
            removidos += 1
        else:
            mantidos.append(f)
    return mantidos, removidos


def _sort_key(f: Finding):
    return (-f.sev_rank(), f.tool, f.file, f.line)


def traduzir_achados(achados: list[Finding]) -> None:
    """Passa as mensagens e dicas para o idioma escolhido (--lang)."""
    for f in achados:
        f.message, f.fix = traduzir(f.message), traduzir(f.fix)
        if _LANG != "pt" and f.file.startswith("("):  # local "virtual", sem arquivo
            for pt, en in _LOCAIS_VIRTUAIS_EN.items():
                if f.file.startswith(pt):
                    f.file = en + f.file[len(pt):]
                    break
        traduzir_achados(f.also)


_LOCAIS_VIRTUAIS_EN = {"(falta .gitignore)": "(missing .gitignore)", "(ambiente)": "(environment)",
                       "(supabase) tabela ": "(supabase) table "}


def run_gate(ctx: ScanContext, fail_on: list[str], only: list[str] | None,
             ignore: list[str] | None = None, baseline: Counter | None = None,
             strict: bool = False, jobs: int | None = None, group: bool = True) -> GateResult:
    inicio = time.perf_counter()
    result = GateResult(target=ctx.root, fail_on=fail_on, strict=strict,
                        timestamp=datetime.now().isoformat(timespec="seconds"))
    escolhidos = only if only else list(SCANNERS.keys())

    # Quem vai rodar
    fila: list[str] = []
    for nome in escolhidos:
        if nome not in SCANNERS:
            log(f"{C.YELLOW}{T('aviso:')}{C.END} "
                + T("scanner desconhecido '{nome}', ignorando. Opções: {opcoes}",
                    nome=nome, opcoes=", ".join(SCANNERS)))
            continue
        binario, _ = SCANNERS[nome]
        if binario and not tool_available(binario):
            result.skipped.append(f"{nome} ({T('não instalado')})")
            log(f"{C.GRAY}[gate] {nome}: {T('não instalado — pulando')}{C.END}")
            continue
        fila.append(nome)

    if fila:
        workers = max(1, min(jobs or len(fila), len(fila)))
        modo = T("em paralelo") if workers > 1 else T("um por vez")
        log(f"{C.CYAN}[gate] " + T("rodando {modo}: {lista}  (tempo limite: {s}s cada)",
                                   modo=modo, lista=", ".join(fila), s=ctx.timeout) + C.END)

    def _executar(nome: str):
        t0 = time.perf_counter()
        try:
            return nome, SCANNERS[nome][1](ctx), None, time.perf_counter() - t0
        except Exception as e:  # noqa: BLE001
            return nome, None, e, time.perf_counter() - t0

    brutos: list[Finding] = []
    if fila:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futuros = [pool.submit(_executar, n) for n in fila]
            for fut in as_completed(futuros):
                nome, achados, erro, dur = fut.result()
                result.timings[nome] = round(dur, 2)
                if isinstance(erro, ScannerSkip):
                    result.skipped.append(f"{nome} ({erro})")
                    log(f"{C.GRAY}[gate] {nome}: {T('pulado — {motivo}', motivo=erro)}{C.END}")
                elif isinstance(erro, ScannerParcial):
                    result.ran.append(nome)
                    brutos.extend(erro.achados)
                    result.failed.append(f"{nome} ({T('parcial: {motivo}', motivo=erro)})")
                    log(f"{C.YELLOW}[gate] {nome}: "
                        + T("{n} achado(s) ({s:.1f}s)", n=len(erro.achados), s=dur)
                        + f" — {T('parcial: {motivo}', motivo=erro)}{C.END}")
                elif isinstance(erro, subprocess.TimeoutExpired):
                    result.failed.append(f"{nome} ({T('tempo esgotado: {s}s', s=ctx.timeout)})")
                    log(f"{C.YELLOW}[gate] {nome}: {T('tempo esgotado ({s}s)', s=ctx.timeout)}{C.END}")
                elif erro is not None:
                    result.failed.append(f"{nome} ({erro})")
                    log(f"{C.YELLOW}[gate] {nome}: {T('falhou ao executar — {erro}', erro=erro)}{C.END}")
                else:
                    result.ran.append(nome)
                    brutos.extend(achados or [])
                    log(f"{C.GRAY}[gate] {nome}: "
                        + T("{n} achado(s) ({s:.1f}s)", n=len(achados or []), s=dur) + C.END)
    # ordem estável na lista de scanners
    result.ran.sort(key=lambda n: list(SCANNERS).index(n))
    result.nada_rodou = not result.ran

    # Caminhos padronizados (relativos à raiz do projeto)
    root_abs = Path(ctx.root).resolve()
    cwd = Path.cwd()
    for f in brutos:
        f.file = _normalize_file(f.file, root_abs, cwd)
        classificar(f)
        # código de teste não vai pra produção: o custom já rebaixa os dele;
        # aqui vale o mesmo para bandit e semgrep (menos regra de segredo vazado)
        if (f.tool in ("bandit", "semgrep") and f.severity not in ("LOW", "INFO")
                and not re.search(r"(?i)secret|credential|password|token|private.key", f.rule)
                and _eh_arquivo_de_teste(f.file)):
            f.message += M(" [arquivo de teste: era {sev}]", sev=f.severity)
            f.severity = "LOW"
        elif (ctx.examples_low and f.tool in ("bandit", "semgrep")
                and f.severity not in ("LOW", "INFO")
                and not re.search(r"(?i)secret|credential|password|token|private.key", f.rule)
                and _eh_codigo_de_exemplo(f.file)):
            f.message += M(" [código de exemplo: era {sev}]", sev=f.severity)
            f.severity = "LOW"

    # Arquivos que o .gitignore ignora não vão pro GitHub: não reprovam
    if ctx.gitignored:
        antes = len(brutos)
        brutos = [f for f in brutos if not _is_gitignored(f.file, ctx.gitignored)]
        result.gitignored_count = antes - len(brutos)

    # Modo --changed: fica só o que está nos arquivos alterados
    if ctx.changed is not None:
        alterados = set(ctx.changed)
        brutos = [f for f in brutos if f.file in alterados]

    cache = LineCache(ctx.root)
    achados = dedupe(brutos)
    achados, result.inline_ignored = apply_inline_ignores(achados, cache, result.excecoes_avisos)
    achados, result.ignored_count = apply_ignore(achados, ignore or [], result.excecoes_avisos)
    if baseline is not None:
        achados, result.baseline_count, resolvidos = apply_baseline(achados, baseline, cache)
        # no modo --changed, nem tudo foi analisado; "resolvidos" não faz sentido
        result.baseline_resolved = resolvidos if ctx.changed is None else 0

    # Dependência explorada de verdade (CISA KEV) ou com EPSS alto sobe de gravidade.
    # Depois do baseline e das exceções: só consulta o que ainda vai aparecer.
    if ctx.exploit_intel:
        avisos: list[str] = []
        n_kev, n_epss = aplicar_exploracao(achados, ctx.epss_threshold, avisos)
        result.exploracao = {"consultado": True, "kev": n_kev, "epss_alto": n_epss,
                             "epss_limiar": ctx.epss_threshold, "avisos": avisos}
        if n_kev or n_epss:
            log(f"{C.GRAY}[gate] " + T("exploração real: {k} na lista KEV da CISA, {e} com EPSS "
                                       ">= {lim}%", k=n_kev, e=n_epss,
                                       lim=_pct(ctx.epss_threshold)) + C.END)
        for a in avisos:
            log(f"{C.YELLOW}[gate] {a}{C.END}")

    # agrupa só no fim: baseline e exceções continuam valendo por scanner
    if group:
        achados = group_findings(achados)
    achados.sort(key=_sort_key)
    traduzir_achados(achados)  # só agora: o baseline usou o texto original
    result.findings = achados
    result.passed = apply_policy(achados, fail_on)
    if strict and result.failed:
        result.passed = False
        result.strict_failed = True
    result.total_seconds = round(time.perf_counter() - inicio, 2)
    return result


# =========================================================================== #
# Saídas: terminal, JSON, Markdown, prompt para IA
# =========================================================================== #
def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    contagem = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        contagem[f.severity.upper()] = contagem.get(f.severity.upper(), 0) + 1
    return contagem


def _resultado(result: GateResult) -> str:
    if result.incompleto():
        return T("INCOMPLETO")
    return T("PASSOU") if result.passed else T("REPROVOU")


def _icone(result: GateResult) -> str:
    return "⚠" if result.incompleto() else ("✔" if result.passed else "✘")


def _texto_incompleto(result: GateResult, curto: bool = False) -> str:
    """Por que o resultado não vale como aprovado."""
    if result.nada_rodou:
        txt = T("nenhum scanner terminou: nada foi conferido.")
    else:
        txt = T("nada bloqueante no que foi conferido, mas faltou uma parte.")
    if result.failed:
        nomes = [x.split(" (", 1)[0] for x in result.failed] if curto else result.failed
        txt += " " + T("Com erro ou parcial: {lista}.", lista=", ".join(nomes))
        if not result.nada_rodou:  # sem nada conferido, o código de saída já é 3
            txt += " " + T("Use --strict para reprovar nesse caso.")
    return txt


def _avisos_por_estado(result: GateResult) -> tuple[list[dict], list[dict]]:
    """(vencidas ou com data inválida, vencendo em breve)."""
    vencidas = [a for a in result.excecoes_avisos if a["estado"] in ("vencida", "invalida")]
    vencendo = [a for a in result.excecoes_avisos if a["estado"] == "vencendo"]
    return vencidas, vencendo


def _texto_aviso_excecao(a: dict) -> str:
    if a["estado"] == "vencida":
        txt = T("{onde} [{regras}] venceu em {data}", onde=a["onde"], regras=a["regras"], data=a["ate"])
    elif a["estado"] == "invalida":
        txt = T("{onde} [{regras}] data inválida: {data} (use AAAA-MM-DD)",
                onde=a["onde"], regras=a["regras"], data=a["ate"])
    else:
        txt = T("{onde} [{regras}] vence em {data}", onde=a["onde"], regras=a["regras"], data=a["ate"])
    if a["responsavel"]:
        txt += T(" — responsável: {nome}", nome=a["responsavel"])
    return txt


def print_report(result: GateResult, fail_on: list[str]) -> None:
    contagem = count_by_severity(result.findings)
    resumo = "  ".join(f"{s}:{contagem[s]}"
                       for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    linha = f"{C.GRAY}-----------------------------------------------------------{C.END}"

    if not _QUIET:
        print()
        print(f"{C.BOLD}================ {T('RELATÓRIO DO SECURITY GATE')} ================{C.END}")
        if result.changed_info:
            print(T("Modo: {modo}", modo=result.changed_info))
        print(T("Scanners executados: {lista}", lista=", ".join(result.ran) or T("(nenhum)")))
        if result.skipped:
            print(f"{C.GRAY}{T('Pulados: {lista}', lista=', '.join(result.skipped))}{C.END}")
        if result.failed:
            print(f"{C.YELLOW}{T('Com erro: {lista}', lista=', '.join(result.failed))}{C.END}")
        print(T("Total de achados: {n}   [{resumo}]", n=len(result.findings), resumo=resumo))
        juntados = sum(len(f.also) for f in result.findings)
        if juntados:
            print(f"{C.GRAY}" + T("Repetidos entre scanners (juntados): {n} — use --no-group "
                                  "para ver separado", n=juntados) + C.END)
        if result.baseline_count or result.baseline_file:
            print(f"{C.GRAY}" + T("Já existiam (baseline, não reprovam): {n}",
                                  n=result.baseline_count) + C.END)
        if result.baseline_resolved:
            print(f"{C.GREEN}" + T("Do baseline, {n} problema(s) já foram corrigidos — rode "
                                   "--baseline-create para atualizar.",
                                   n=result.baseline_resolved) + C.END)
        if result.inline_ignored:
            print(f"{C.GRAY}" + T("Ignorados no código (gate: ignore): {n}",
                                  n=result.inline_ignored) + C.END)
        if result.gitignored_count:
            print(f"{C.GRAY}" + T("Em arquivos do .gitignore (não contam): {n} — use "
                                  "--no-gitignore para incluir", n=result.gitignored_count) + C.END)
        if result.ignored_count:
            print(f"{C.GRAY}" + T("Ignorados pela lista de exceções: {n}",
                                  n=result.ignored_count) + C.END)
        vencidas, vencendo = _avisos_por_estado(result)
        if vencidas:
            print(f"{C.YELLOW}" + T("Exceções vencidas (os achados voltaram a contar): {n}",
                                    n=len(vencidas)) + C.END)
            for a in vencidas:
                print(f"{C.YELLOW}  • {_texto_aviso_excecao(a)}{C.END}")
        if vencendo:
            print(f"{C.GRAY}" + T("Exceções que vencem em até {d} dias: {n}",
                                  d=VENCE_EM_BREVE_DIAS, n=len(vencendo)) + C.END)
            for a in vencendo:
                print(f"{C.GRAY}  • {_texto_aviso_excecao(a)}{C.END}")
        for a in result.exploracao.get("avisos", []):
            print(f"{C.YELLOW}" + T("aviso:") + f" {a}{C.END}")
        politica = T("reprova se houver {sevs}", sevs=", ".join(fail_on))
        if result.strict:
            politica += T(" — modo estrito (scanner com erro também reprova)")
        print(T("Política: {politica}", politica=politica))
        print(f"{C.GRAY}" + T("Tempo total: {s:.1f}s", s=result.total_seconds) + C.END)
        print(linha)
        for f in result.findings:
            cor = C.RED if f.sev_rank() >= SEVERITY_ORDER["HIGH"] else C.YELLOW
            regra = f" [{f.rule}]" if f.rule else ""
            print(f"  {cor}[{f.severity:<8}]{C.END} ({f.tool}){regra} {f.message}")
            epss_baixo = f"EPSS {_pct(f.epss)}%" if f.epss is not None and not f.exploited() else ""
            onde = "  ·  ".join(x for x in (f.location(), classificacao_texto(f), epss_baixo) if x)
            if onde:
                print(f"             {C.GRAY}{onde}{C.END}")
            if f.exploited():
                print(f"             {C.RED if f.kev else C.YELLOW}⚠ {exploracao_texto(f)}{C.END}")
            if f.also:
                print(f"             {C.GRAY}" + T("também apontado por: {lista}",
                                                   lista=also_text(f)) + C.END)
            if f.fix:
                print(f"             {C.GRAY}↳ {f.fix}{C.END}")
        print(linha)
        deps = dependency_summary(result.findings)
        if deps:
            print(f"{C.BOLD}{T('Dependências vulneráveis (resumo):')}{C.END}")
            for p in deps:
                cor = C.RED if SEVERITY_ORDER[p["pior"]] >= SEVERITY_ORDER["HIGH"] else C.YELLOW
                print(f"  {cor}•{C.END} {_resumo_dep_texto(p)}")
            print(linha)

    rotulo = T("RESULTADO:")
    passou = f"{C.GREEN}{C.BOLD}✔ {T('PASSOU')}{C.END}"
    reprovou = f"{C.RED}{C.BOLD}✘ {T('REPROVOU')}{C.END}"
    if result.incompleto():
        # sem --quiet, o motivo de cada scanner já apareceu na linha "Com erro"
        print(f"{rotulo} {C.YELLOW}{C.BOLD}⚠ {T('INCOMPLETO')}{C.END} — {C.YELLOW}"
              + _texto_incompleto(result, curto=not _QUIET)
              + C.END + (f"  [{resumo}]" if _QUIET else ""))
    elif result.passed:
        print(f"{rotulo} {passou} — " + T("pode seguir pro próximo passo.")
              + (f"  [{resumo}]" if _QUIET else ""))
    else:
        motivo = ""
        if result.strict_failed and apply_policy(result.findings, fail_on):
            motivo = T(" (modo estrito: scanner com erro)")
        if _QUIET:
            print(f"{rotulo} {reprovou}{motivo} — "
                  + T("rode sem --quiet para ver os detalhes.") + f"  [{resumo}]")
        else:
            print(f"{rotulo} {reprovou}{motivo} — " + T("corrija os pontos acima antes de seguir."))
    if not _QUIET:
        print(f"{C.BOLD}==========================================================={C.END}")


def dependency_summary(findings: list[Finding]) -> list[dict]:
    """Um resumo por pacote vulnerável: quantas falhas e para qual versão ir."""
    pacotes: dict[str, dict] = {}
    for f in findings:
        if not f.package:
            continue
        p = pacotes.setdefault(_pkg_key(f.package), {
            "pacote": f.package, "versao": "", "falhas": 0, "pior": "INFO",
            "atualizar_para": "", "indireta": f.indirect, "arquivo": f.file,
            "explorada_kev": False, "epss_max": None, "epss_alto": False})
        p["falhas"] += 1
        p["explorada_kev"] = p["explorada_kev"] or f.kev
        p["epss_alto"] = p["epss_alto"] or f.epss_high
        if f.epss is not None and (p["epss_max"] is None or f.epss > p["epss_max"]):
            p["epss_max"] = f.epss
        versao = re.match(r"\S+ (\S+)", f.message)
        if versao and not p["versao"]:
            p["versao"] = versao.group(1).rstrip(":")
        if SEVERITY_ORDER.get(f.severity.upper(), 0) > SEVERITY_ORDER[p["pior"]]:
            p["pior"] = f.severity.upper()
        for v in [f.fix_version, *(o.fix_version for o in f.also)]:
            if v and (not p["atualizar_para"] or _ver_key(v) > _ver_key(p["atualizar_para"])):
                p["atualizar_para"] = v
    return sorted(pacotes.values(),
                  key=lambda p: (-SEVERITY_ORDER[p["pior"]], -p["falhas"], p["pacote"].lower()))


def _resumo_dep_texto(p: dict) -> str:
    txt = f"{p['pacote']} {p['versao']}".strip() + T(": {n} falha(s), pior {pior}",
                                                     n=p["falhas"], pior=p["pior"])
    if p["atualizar_para"]:
        txt += T(" → atualize para {versao} ou mais nova", versao=p["atualizar_para"])
    if p["indireta"]:
        txt += T(" (indireta)")
    if p.get("explorada_kev"):
        txt += " — " + T("explorada ativamente (CISA KEV)")
    elif p.get("epss_alto") and p.get("epss_max") is not None:
        txt += " — " + T("EPSS {p}% de chance de exploração em 30 dias", p=_pct(p["epss_max"]))
    return txt


def to_dict(result: GateResult) -> dict:
    return {
        "versao_gate": __version__,
        "alvo": result.target,
        "data": result.timestamp,
        "resultado": "PASSOU" if result.passed else "REPROVOU",
        "result": "PASSED" if result.passed else "FAILED",
        "incompleto": result.incompleto(),
        "idioma": _LANG,
        "modo": result.changed_info or "projeto completo",
        "politica_reprova": result.fail_on,
        "modo_estrito": result.strict,
        "scanners_executados": result.ran,
        "scanners_pulados": result.skipped,
        "scanners_com_erro": result.failed,
        "baseline": {"arquivo": result.baseline_file,
                     "ja_existiam": result.baseline_count,
                     "corrigidos_desde_o_baseline": result.baseline_resolved},
        "ignorados_no_codigo": result.inline_ignored,
        "ignorados_pelo_gitignore": result.gitignored_count,
        "ignorados_por_excecao": result.ignored_count,
        "excecoes_com_validade": result.excecoes_avisos,
        "exploracao_real": result.exploracao or {"consultado": False},
        "tempo_por_scanner_s": result.timings,
        "tempo_total_s": result.total_seconds,
        "contagem": count_by_severity(result.findings),
        "achados": [asdict(f) for f in result.findings],
        "dependencias": dependency_summary(result.findings),
    }


def to_markdown(result: GateResult) -> str:
    c = count_by_severity(result.findings)
    status = f"{_icone(result)} {_resultado(result)}"
    if result.incompleto():
        status += " — " + _texto_incompleto(result, curto=True)
    linhas = [
        T("# Relatório do Security Gate"),
        "",
        T("- **Resultado:** {status}", status=status),
        T("- **Alvo:** `{alvo}`", alvo=result.target),
        T("- **Data:** {data}", data=result.timestamp),
        T("- **Modo:** {modo}", modo=result.changed_info or T("projeto completo")),
        T("- **Política:** reprova se houver {sevs}", sevs=", ".join(result.fail_on))
        + (T(" (modo estrito)") if result.strict else ""),
        T("- **Scanners executados:** {lista}", lista=", ".join(result.ran) or T("(nenhum)")),
    ]
    if result.skipped:
        linhas.append(T("- **Pulados:** {lista}", lista=", ".join(result.skipped)))
    if result.failed:
        linhas.append(T("- **Com erro:** {lista}", lista=", ".join(result.failed)))
    if result.baseline_file:
        linhas.append(T("- **Baseline:** {n} já existiam (não reprovam)", n=result.baseline_count)
                      + (T("; {n} corrigidos desde então", n=result.baseline_resolved)
                         if result.baseline_resolved else ""))
    if result.inline_ignored:
        linhas.append(T("- **Ignorados no código (gate: ignore):** {n}", n=result.inline_ignored))
    if result.gitignored_count:
        linhas.append(T("- **Em arquivos do .gitignore (não contam):** {n}",
                        n=result.gitignored_count))
    if result.ignored_count:
        linhas.append(T("- **Ignorados por exceção:** {n}", n=result.ignored_count))
    vencidas, vencendo = _avisos_por_estado(result)
    if vencidas:
        linhas.append(T("- **Exceções vencidas (os achados voltaram a contar):** {n}", n=len(vencidas)))
        linhas += [f"  - {_texto_aviso_excecao(a)}" for a in vencidas]
    if vencendo:
        linhas.append(T("- **Exceções que vencem em até {d} dias:** {n}",
                        d=VENCE_EM_BREVE_DIAS, n=len(vencendo)))
        linhas += [f"  - {_texto_aviso_excecao(a)}" for a in vencendo]
    linhas.append(T("- **Tempo total:** {s:.1f}s", s=result.total_seconds))
    linhas += [
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
        "|---|---|---|---|---|",
        f"| {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {c['INFO']} |",
        "",
    ]
    if result.findings:
        linhas += [T("## Achados"), "",
                   T("| Severidade | Ferramenta | Regra | Local | Problema | Como corrigir |"),
                   "|---|---|---|---|---|---|"]
        for f in result.findings:
            msg = f.message.replace("|", "\\|").replace("\n", " ")
            fix = (f.fix or "-").replace("|", "\\|")
            if f.also:
                msg += (" _(" + T("também: {lista}", lista=also_text(f)) + ")_").replace("|", "\\|")
            if f.exploited():
                msg += f" **⚠ {exploracao_texto(f)}**".replace("|", "\\|")
            elif f.epss is not None:
                msg += f" _(EPSS {_pct(f.epss)}%)_"
            regra = f.rule or "-"
            classe = " · ".join(x for x in (f.cwe, f.owasp) if x)
            if classe:
                regra += f"<br>{classe}"
            linhas.append(f"| {f.severity} | {f.tool} | {regra} | "
                          f"`{f.location() or '-'}` | {msg} | {fix} |")
        deps = dependency_summary(result.findings)
        if deps:
            linhas += ["", T("## Dependências vulneráveis (resumo)"), ""]
            linhas += [f"- {_resumo_dep_texto(p)}" for p in deps]
    elif result.nada_rodou:
        linhas.append(T("_Nada foi conferido._"))
    else:
        linhas.append(T("_Nenhum achado novo._") if result.baseline_file else T("_Nenhum achado._"))
    return "\n".join(linhas) + "\n"


def to_ai_prompt(result: GateResult, rerun_cmd: str = "") -> str:
    """Texto pronto para colar numa IA (Claude, Claude Code, etc.) corrigir."""
    gatilho = {s.upper() for s in result.fail_on}
    bloqueiam = [f for f in result.findings if f.severity.upper() in gatilho]
    avisos = [f for f in result.findings if f.severity.upper() not in gatilho]
    rerun_cmd = rerun_cmd or f'python security_gate.py "{result.target}"'

    if result.incompleto():
        return (T("O security gate ficou INCOMPLETO: {motivo}", motivo=_texto_incompleto(result))
                + "\n" + T("Não altere o código por causa disso: resolva o erro do scanner e "
                           "rode de novo.") + "\n")
    if result.passed:
        return (T("O security gate PASSOU. Não há problemas bloqueantes.") + "\n"
                + (T("Há {n} aviso(s) não bloqueante(s) que podem ser revisados depois.",
                     n=len(avisos)) + "\n" if avisos else ""))

    linhas = []
    if not bloqueiam and result.strict_failed:
        linhas += [
            T("O security gate REPROVOU porque um ou mais scanners não conseguiram rodar "
              "(modo estrito):"),
            *[f"- {x}" for x in result.failed],
            "",
            T("Verifique se a ferramenta está instalada corretamente ou aumente o tempo "
              "limite (--timeout). Não altere o código por causa disso."),
        ]
        return "\n".join(linhas) + "\n"

    linhas += [
        T("O security gate REPROVOU este código. Corrija os problemas abaixo."),
        "",
        T("Regras:"),
        T("- Corrija apenas o necessário para resolver cada problema."),
        T("- Não altere funcionalidades que já estão funcionando."),
        T("- Segredos (API keys, senhas) devem sair do código e ir para variáveis "
          "de ambiente (.env) — e o .env deve estar no .gitignore."),
        T("- Se um segredo real apareceu no código, avise que ele precisa ser revogado."),
        T("- Só use '# gate: ignore REGRA (motivo)' se tiver CERTEZA de que é falso "
          "alarme, e explique o motivo."),
        T("- Entregue os arquivos alterados completos."),
        "",
        T("PROBLEMAS BLOQUEANTES ({n}):", n=len(bloqueiam)),
    ]
    for i, f in enumerate(bloqueiam, 1):
        regra = f" [{f.rule}]" if f.rule else ""
        if f.cwe:
            regra += f" [{f.cwe}]"
        local = T(" em {local}", local=f.location()) if f.location() else ""
        linhas.append(f"{i}. [{f.severity}] ({f.tool}){regra}{local}: {f.message}")
        if f.exploited():
            linhas.append(f"   ⚠ {exploracao_texto(f)}")
        if f.also:
            linhas.append("   " + T("(mesmo problema, também apontado por: {lista})",
                                    lista=also_text(f)))
        if f.fix:
            linhas.append("   " + T("Dica: {dica}", dica=f.fix))
    if avisos:
        linhas += ["", T("AVISOS NÃO BLOQUEANTES ({n}) — corrija se for simples:", n=len(avisos))]
        for f in avisos:
            local = T(" em {local}", local=f.location()) if f.location() else ""
            linhas.append(f"- [{f.severity}] ({f.tool}){local}: {f.message}")
    linhas += [
        "",
        T("Depois de corrigir, rode de novo:"),
        f"    {rerun_cmd}",
        T("e repita até o resultado ser PASSOU."),
    ]
    return "\n".join(linhas) + "\n"


def save_text(path: str, content: str) -> None:
    Path(path).write_text(content, encoding="utf-8")
    log(f"{C.GRAY}[gate] {T('salvo: {arquivo}', arquivo=path)}{C.END}")


# =========================================================================== #
# SARIF 2.1.0 — formato padrão de resultados de segurança
# (VS Code "SARIF Viewer", aba Security do GitHub, Azure DevOps, etc.)
# =========================================================================== #
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
               "LOW": "note", "INFO": "note"}
# Nota 0–10 que o GitHub usa para mostrar a gravidade (crítico/alto/médio/baixo)
SARIF_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5",
                           "LOW": "2.0", "INFO": "0.0"}
TOOL_URLS = {
    "bandit": "https://github.com/PyCQA/bandit",
    "semgrep": "https://semgrep.dev",
    "pip-audit": "https://github.com/pypa/pip-audit",
    "osv-scanner": "https://github.com/google/osv-scanner",
    "gitleaks": "https://github.com/gitleaks/gitleaks",
}


def to_sarif(result: GateResult) -> dict:
    """Um 'run' por ferramenta, como recomenda o padrão SARIF."""
    cache = LineCache(result.target)
    try:
        raiz_uri = Path(result.target).resolve().as_uri().rstrip("/") + "/"
    except (OSError, ValueError):
        raiz_uri = ""

    por_tool: dict[str, list[Finding]] = {}
    for f in flatten_findings(result.findings):
        por_tool.setdefault(f.tool, []).append(f)

    runs = []
    for tool in sorted(por_tool):
        achados = por_tool[tool]
        regras: dict[str, dict] = {}
        resultados = []
        for f in achados:
            rid = f.rule or f"{tool}-generico"
            if rid not in regras:
                descricao = (T(RULE_INFO[rid][1]) if tool == "custom" and rid in RULE_INFO
                             else f.message)
                regras[rid] = {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": descricao[:200]},
                    "fullDescription": {"text": descricao},
                    "help": {"text": f.fix or descricao},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                    "properties": {
                        "tags": ["security"],
                        "security-severity": SARIF_SECURITY_SEVERITY.get(f.severity, "5.5"),
                    },
                }
                # tags no formato que o GitHub e o CodeQL usam (external/cwe/cwe-089)
                if f.cwe:
                    num = f.cwe.split("-", 1)[1]
                    regras[rid]["properties"]["tags"].append(f"external/cwe/cwe-{int(num):03d}")
                    regras[rid]["helpUri"] = cwe_url(f.cwe)
                if f.owasp:
                    regras[rid]["properties"]["tags"].append(
                        f"external/owasp/owasp-{f.owasp.split(':')[0].lower()}")
            else:
                # a regra fica com a gravidade MAIS alta entre os achados dela
                atual = float(regras[rid]["properties"]["security-severity"])
                nova = float(SARIF_SECURITY_SEVERITY.get(f.severity, "5.5"))
                if nova > atual:
                    regras[rid]["properties"]["security-severity"] = str(nova)
                    regras[rid]["defaultConfiguration"]["level"] = SARIF_LEVEL.get(f.severity, "warning")

            texto = f.message + (f"\nComo corrigir: {f.fix}" if f.fix else "")
            res = {
                "ruleId": rid,
                "ruleIndex": list(regras).index(rid),
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": texto},
                "properties": {"severity": f.severity,
                               **({"cisaKev": True} if f.kev else {}),
                               **({"epss": f.epss, "epssPercentile": f.epss_percentile}
                                  if f.epss is not None else {}),
                               **({"originalSeverity": f.original_severity}
                                  if f.original_severity else {})},
                "partialFingerprints": {"securityGate/v1": fingerprint(f, cache)},
            }
            if f.file and not f.file.startswith("("):
                local = {"physicalLocation": {"artifactLocation": {
                    "uri": quote(_posix(f.file), safe="/"), "uriBaseId": "%SRCROOT%"}}}
                if f.line and f.line > 0:
                    local["physicalLocation"]["region"] = {"startLine": int(f.line)}
                res["locations"] = [local]
            resultados.append(res)

        driver = {"name": f"security-gate/{tool}", "version": __version__,
                  "rules": list(regras.values())}
        if tool in TOOL_URLS:
            driver["informationUri"] = TOOL_URLS[tool]
        run = {
            "tool": {"driver": driver},
            "results": resultados,
            "automationDetails": {"id": f"security-gate/{tool}/"},
        }
        if raiz_uri:
            run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": raiz_uri}}
        runs.append(run)

    if not runs:
        # SARIF válido e "limpo": uma execução sem resultados
        runs.append({
            "tool": {"driver": {"name": "security-gate", "version": __version__,
                                "rules": []}},
            "results": [],
            "automationDetails": {"id": "security-gate/"},
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }


# =========================================================================== #
# Relatório HTML (arquivo único, funciona offline, claro/escuro automático)
# =========================================================================== #
SEV_LABEL_PT = {"CRITICAL": "Crítico", "HIGH": "Alto", "MEDIUM": "Médio",
                "LOW": "Baixo", "INFO": "Info"}
SEV_ICON = {"CRITICAL": "⛔", "HIGH": "▲", "MEDIUM": "◆", "LOW": "●", "INFO": "○"}

HTML_CSS = """
:root{color-scheme:light;--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;
--grid:#e7e7e7;--axis:#c2c2c2;--ring:rgba(11,11,11,.10);
--crit:#dc3c3d;--high:#f18a59;--med:#fbb315;--low:#8f8f8f;--info:#c2c2c2;--good:#0aac23;
--good-ink:#006c10;--chip:#f1f1f1}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#0b0b0b;--surface:#191919;
--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);
--low:#8a8a8a;--info:#5a5a5a;--good-ink:#53c556;--chip:#242424}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px 48px}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:15px;margin:0 0 12px}
.sub{color:var(--ink2);font-size:13px}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:18px;margin-top:16px}
.verdict{display:flex;align-items:center;gap:14px;font-size:18px;font-weight:600}
.verdict .ico{width:40px;height:40px;border-radius:50%;display:grid;place-items:center;
color:#fff;font-size:22px;flex:none}
.verdict.pass .ico{background:var(--good)} .verdict.fail .ico{background:var(--crit)}
.verdict.part .ico{background:var(--med);color:#191919}
.verdict small{display:block;font-weight:400;font-size:13px;color:var(--ink2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:16px}
.tile{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:14px 16px}
.tile .v{font-size:28px;font-weight:600;line-height:1.2}
.tile .k{color:var(--ink2);font-size:12px}
.grid2{display:grid;grid-template-columns:1.2fr 1fr;gap:16px}
@media (max-width:760px){.grid2{grid-template-columns:1fr}}
.meta{margin:0;padding:0;list-style:none;font-size:13px}
.meta li{padding:6px 0;border-bottom:1px solid var(--grid);display:flex;gap:8px}
.meta li:last-child{border-bottom:0}
.meta b{min-width:150px;color:var(--ink2);font-weight:500}
.bars{display:flex;flex-direction:column;gap:2px}
.brow{display:grid;grid-template-columns:84px 1fr 34px;align-items:center;gap:10px;
padding:3px 6px;border-radius:6px}
.brow:hover{background:var(--chip)}
.brow .lbl{color:var(--ink2);font-size:13px;text-align:right;white-space:nowrap}
.brow .track{border-left:1px solid var(--axis);height:26px;display:flex;align-items:center}
.brow .bar{height:16px;border-radius:0 4px 4px 0}
.brow .val{font-weight:600;font-variant-numeric:tabular-nums}
#tip{position:fixed;pointer-events:none;background:var(--surface);color:var(--ink);
border:1px solid var(--ring);border-radius:8px;padding:6px 10px;font-size:12px;
box-shadow:0 4px 14px rgba(0,0,0,.12);display:none;z-index:9}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.chipbtn{border:1px solid var(--ring);background:var(--chip);color:var(--ink);border-radius:999px;
padding:4px 12px;font:inherit;font-size:13px;cursor:pointer;display:inline-flex;gap:6px;align-items:center}
.chipbtn[aria-pressed=false]{opacity:.45}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block;flex:none}
select,input[type=search]{font:inherit;font-size:13px;padding:5px 10px;border-radius:8px;
border:1px solid var(--ring);background:var(--surface);color:var(--ink)}
input[type=search]{flex:1;min-width:180px}
.f{border-top:1px solid var(--grid);padding:12px 0;display:grid;grid-template-columns:110px 1fr;gap:12px}
.f:first-of-type{border-top:0}
.sev{display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:13px}
.f .msg{font-weight:500}
.f .loc{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--ink2);word-break:break-all}
.f .fix{font-size:13px;color:var(--ink2);margin-top:4px}
.tag{font-size:11px;padding:1px 8px;border-radius:999px;background:var(--chip);color:var(--ink2);margin-left:6px}
.empty{color:var(--ink2);padding:20px 0;text-align:center}
.warn{color:var(--ink);background:var(--chip);border-radius:8px;padding:8px 12px;font-size:13px;margin-top:8px}
footer{color:var(--ink2);font-size:12px;margin-top:24px;text-align:center}
@media print{.filters{display:none}.card,.tile{break-inside:avoid}}
"""

HTML_JS = """
(function(){
  var tip=document.getElementById('tip');
  document.querySelectorAll('.bars .brow').forEach(function(r){
    r.addEventListener('mousemove',function(e){
      tip.textContent=r.getAttribute('data-tip');tip.style.display='block';
      tip.style.left=(e.clientX+14)+'px';tip.style.top=(e.clientY+12)+'px';});
    r.addEventListener('mouseleave',function(){tip.style.display='none';});
  });
  var ativos=new Set(Array.from(document.querySelectorAll('.chipbtn')).map(function(b){return b.dataset.sev;}));
  var sel=document.getElementById('ftool'), busca=document.getElementById('fbusca'),
      cont=document.getElementById('fcount'), vazio=document.getElementById('fvazio');
  function aplicar(){
    var t=sel?sel.value:'', q=(busca?busca.value:'').toLowerCase(), n=0;
    document.querySelectorAll('.f').forEach(function(el){
      var ok=ativos.has(el.dataset.sev)&&(!t||el.dataset.tool===t)&&
             (!q||el.dataset.busca.indexOf(q)>=0);
      el.hidden=!ok; if(ok)n++;});
    if(cont)cont.textContent=n; if(vazio)vazio.hidden=n>0;
  }
  document.querySelectorAll('.chipbtn').forEach(function(b){
    b.addEventListener('click',function(){
      var on=b.getAttribute('aria-pressed')==='true';
      b.setAttribute('aria-pressed',on?'false':'true');
      if(on)ativos.delete(b.dataset.sev);else ativos.add(b.dataset.sev);aplicar();});
  });
  if(sel)sel.addEventListener('change',aplicar);
  if(busca)busca.addEventListener('input',aplicar);
})();
"""


def _sev_var(sev: str) -> str:
    return {"CRITICAL": "--crit", "HIGH": "--high", "MEDIUM": "--med",
            "LOW": "--low", "INFO": "--info"}.get(sev, "--low")


def _sev_label(sev: str) -> str:
    return T(SEV_LABEL_PT[sev]) if sev in SEV_LABEL_PT else sev


def _severity_chart_html(contagem: dict[str, int]) -> str:
    """Barras horizontais em HTML (o texto não encolhe no celular).
    Cada barra tem nome e valor escritos — a cor nunca é a única pista."""
    ordem = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    total = sum(contagem.get(s, 0) for s in ordem)
    maior = max([contagem.get(s, 0) for s in ordem] + [1])
    linhas = ['<div class="bars" role="img" aria-label="' + html.escape(
        T("Achados por gravidade: {lista}",
          lista=", ".join(f"{_sev_label(s)} {contagem.get(s, 0)}" for s in ordem)), quote=True)
              + '">']
    for sev in ordem:
        n = contagem.get(sev, 0)
        largura = 0 if n == 0 else max(1.5, 100 * n / maior)
        pct = (100 * n / total) if total else 0
        dica = T("{sev}: {n} achado(s) — {pct:.0f}% do total", sev=_sev_label(sev), n=n, pct=pct)
        barra = (f'<div class="bar" style="width:{largura:.1f}%;background:var({_sev_var(sev)})">'
                 f'</div>' if n else "")
        linhas.append(
            f'<div class="brow" data-tip="{html.escape(dica, quote=True)}" aria-hidden="true">'
            f'<span class="lbl">{SEV_ICON[sev]} {_sev_label(sev)}</span>'
            f'<div class="track">{barra}</div><span class="val">{n}</span></div>')
    linhas.append("</div>")
    return "".join(linhas)


def to_html(result: GateResult) -> str:
    e = lambda s: html.escape(str(s), quote=True)  # noqa: E731 — TUDO passa por aqui
    c = count_by_severity(result.findings)
    gatilho = {s.upper() for s in result.fail_on}
    bloqueantes = sum(1 for f in result.findings if f.severity.upper() in gatilho)
    ok = result.passed

    titulo_v = _resultado(result)
    if result.incompleto():
        sub_v = _texto_incompleto(result, curto=True)
    elif ok:
        sub_v = T("Nenhum problema bloqueante. Pode seguir para o próximo passo.")
    elif result.strict_failed and not bloqueantes:
        sub_v = T("Modo estrito: um ou mais scanners não conseguiram rodar.")
    else:
        sub_v = T("{n} problema(s) bloqueante(s). Corrija antes de seguir.", n=bloqueantes)

    try:
        formato = "%Y-%m-%d %H:%M" if _LANG == "en" else "%d/%m/%Y %H:%M"
        data_legivel = datetime.fromisoformat(result.timestamp).strftime(formato)
    except (TypeError, ValueError):
        data_legivel = result.timestamp
    meta = [(T("Projeto"), result.target), (T("Data"), data_legivel),
            (T("Modo"), result.changed_info or T("projeto completo")),
            (T("Política"), T("reprova se houver {sevs}", sevs=", ".join(result.fail_on))
             + (T(" (modo estrito)") if result.strict else "")),
            (T("Scanners executados"), ", ".join(result.ran) or T("(nenhum)"))]
    if result.skipped:
        meta.append((T("Pulados"), ", ".join(result.skipped)))
    if result.failed:
        meta.append((T("Com erro"), ", ".join(result.failed)))
    if result.baseline_file:
        txt = T("{n} já existiam (não reprovam)", n=result.baseline_count)
        if result.baseline_resolved:
            txt += T("; {n} corrigido(s) desde então", n=result.baseline_resolved)
        meta.append(("Baseline", txt))
    if result.inline_ignored:
        meta.append((T("Ignorados no código"), str(result.inline_ignored)))
    if result.gitignored_count:
        meta.append((T("Em arquivos do .gitignore"), str(result.gitignored_count)))
    if result.ignored_count:
        meta.append((T("Ignorados por exceção"), str(result.ignored_count)))
    vencidas, vencendo = _avisos_por_estado(result)
    if vencidas:
        meta.append((T("Exceções vencidas"), str(len(vencidas))))
    if vencendo:
        meta.append((T("Exceções vencendo"), str(len(vencendo))))
    meta_html = "".join(f"<li><b>{e(k)}</b><span>{e(v)}</span></li>" for k, v in meta)

    tiles = [
        (T("Achados"), len(result.findings)),
        (T("Bloqueantes"), bloqueantes),
        (T("Scanners executados"), len(result.ran)),
        (T("Tempo total"), f"{result.total_seconds:.1f}s"),
    ]
    tiles_html = "".join(f'<div class="tile"><div class="v">{e(v)}</div>'
                         f'<div class="k">{e(k)}</div></div>' for k, v in tiles)

    presentes = [s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if c.get(s)]
    chips = "".join(
        f'<button class="chipbtn" type="button" aria-pressed="true" data-sev="{s}">'
        f'<span class="dot" style="background:var({_sev_var(s)})"></span>'
        f'{e(_sev_label(s))} ({c[s]})</button>' for s in presentes)
    ferramentas = sorted({f.tool for f in result.findings})
    opc = "".join(f'<option value="{e(t)}">{e(t)}</option>' for t in ferramentas)

    itens = []
    for f in result.findings:
        busca = " ".join([f.message, f.file, f.rule, f.tool, f.fix, f.cwe, f.owasp,
                          OWASP_2021.get(f.owasp, ""),
                          *(f"{o.tool} {o.rule}" for o in f.also)]).lower()
        bloq = (f'<span class="tag">{e(T("bloqueia"))}</span>'
                if f.severity.upper() in gatilho else "")
        regra = f'<span class="tag">{e(f.rule)}</span>' if f.rule else ""
        if f.cwe:
            regra += (f'<a class="tag" href="{e(cwe_url(f.cwe))}" target="_blank" '
                      f'rel="noopener noreferrer">{e(f.cwe)}</a>')
        if f.owasp:
            regra += (f'<span class="tag" title="{e("OWASP Top 10 " + OWASP_2021.get(f.owasp, ""))}">'
                      f'OWASP {e(f.owasp)}</span>')
        if f.kev:
            regra += f'<span class="tag">{e(T("explorada (CISA KEV)"))}</span>'
        if f.epss is not None:
            regra += f'<span class="tag">EPSS {e(_pct(f.epss))}%</span>'
        loc = f'<div class="loc">{e(f.location())}</div>' if f.location() else ""
        fix = f'<div class="fix">↳ {e(f.fix)}</div>' if f.fix else ""
        if f.also:
            fix = (f'<div class="loc">{e(T("também apontado por: {lista}", lista=also_text(f)))}'
                   f'</div>' + fix)
        if exploracao_texto(f):
            busca += " " + exploracao_texto(f).lower()
        if f.exploited():
            busca += " kev epss explorada exploited"
            fix = f'<div class="loc">⚠ {e(exploracao_texto(f))}</div>' + fix
        itens.append(
            f'<div class="f" data-sev="{e(f.severity)}" data-tool="{e(f.tool)}" '
            f'data-busca="{e(busca)}">'
            f'<div><span class="sev"><span class="dot" style="background:var({_sev_var(f.severity)})">'
            f'</span>{e(_sev_label(f.severity))}</span>'
            f'<div class="sub">{e(f.tool)}</div></div>'
            f'<div><div class="msg">{e(f.message)}{regra}{bloq}</div>{loc}{fix}</div></div>')

    if result.nada_rodou and not result.findings:
        lista = f'<div class="empty">{e(T("Nada foi conferido."))}</div>'
    elif result.findings:
        lista = (f'<div class="filters">{chips}'
                 f'<select id="ftool" aria-label="{e(T("Filtrar por scanner"))}">'
                 f'<option value="">{e(T("Todos os scanners"))}</option>{opc}</select>'
                 f'<input id="fbusca" type="search" placeholder="{e(T("Buscar arquivo, regra, texto…"))}" '
                 f'aria-label="{e(T("Buscar"))}"></div>'
                 f'<div class="sub" style="margin-bottom:6px">'
                 + T("Mostrando {visiveis} de {total}",
                     visiveis=f'<b id="fcount">{len(result.findings)}</b>',
                     total=len(result.findings))
                 + '</div>'
                 + "".join(itens)
                 + f'<div id="fvazio" class="empty" hidden>{e(T("Nenhum achado com esses filtros."))}</div>')
    else:
        visto = "" if result.incompleto() else " ✔"
        lista = (f'<div class="empty">{e(T("Nenhum achado novo."))}{visto}</div>' if result.baseline_file
                 else f'<div class="empty">{e(T("Nenhum achado."))}{visto}</div>')

    aviso_falha = ""
    if result.failed and not result.strict and not result.incompleto():
        aviso_falha = ('<div class="warn">⚠ ' + e(T(
            "Alguns scanners não conseguiram rodar — o resultado pode estar incompleto. "
            "Use --strict para reprovar nesses casos.")) + '</div>')

    classe = "part" if result.incompleto() else ("pass" if ok else "fail")
    icone = _icone(result)
    idioma = "en" if _LANG == "en" else "pt-BR"
    return f"""<!DOCTYPE html>
<html lang="{idioma}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Gate — {e(titulo_v)} — {e(Path(result.target).resolve().name or result.target)}</title>
<style>{HTML_CSS}</style>
</head>
<body>
<div class="wrap">
  <h1>{e(T("Relatório do Security Gate"))}</h1>
  <div class="sub">{e(result.target)} · {e(data_legivel)} · security_gate v{e(__version__)}</div>

  <div class="card">
    <div class="verdict {classe}"><span class="ico" aria-hidden="true">{icone}</span>
      <div>{e(titulo_v)}<small>{e(sub_v)}</small></div></div>
    {aviso_falha}
  </div>

  <div class="tiles">{tiles_html}</div>

  <div class="grid2">
    <div class="card"><h2>{e(T("Achados por gravidade"))}</h2>{_severity_chart_html(c)}</div>
    <div class="card"><h2>{e(T("Detalhes da execução"))}</h2><ul class="meta">{meta_html}</ul></div>
  </div>

  <div class="card"><h2>{e(T("Achados"))}</h2>{lista}</div>

  <footer>{e(T("Gerado pelo Security Gate — triagem automática de segurança. Não substitui revisão humana."))}</footer>
</div>
<div id="tip" role="tooltip"></div>
<script>{HTML_JS}</script>
</body>
</html>
"""


# =========================================================================== #
# GitHub Actions — workflow pronto
# =========================================================================== #
WORKFLOW_PATH = Path(".github") / "workflows" / "security-gate.yml"

WORKFLOW_TEMPLATE = """\
# Security Gate — roda a cada push/pull request no GitHub.
# Criado por: security-gate --init-ci
#
# Usa a Action do Security Gate, que faz tudo sozinha:
#   1. instala o gate e os scanners
#   2. roda e mostra o resumo na página da execução
#   3. envia o SARIF para a aba Security e guarda os relatórios
#   4. falha o check se o gate REPROVAR
# Opções da Action: https://github.com/vitorricardinho-del/security-gate#github-actions
#
# Aba "Security" do GitHub: é grátis em repositório PÚBLICO. Em repositório
# PRIVADO precisa do GitHub Code Security (pago) — sem ele, o envio do SARIF
# só mostra um aviso e o resto funciona normal.

name: Security Gate

on:
  push:
    branches: [main, master]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write   # para enviar o SARIF à aba Security

jobs:
  security-gate:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - name: Baixar o código
        uses: actions/checkout@v7

      - name: Security Gate
        uses: vitorricardinho-del/security-gate@v{major}
        # with:
        #   fail-on: HIGH CRITICAL      # padrão: o do security_gate.toml
        #   args: --strict              # qualquer opção do security-gate
"""


def init_ci(target: str) -> int:
    raiz = Path(target)
    destino = raiz / WORKFLOW_PATH
    criados = []
    if destino.exists():
        log(f"{C.YELLOW}{T('Já existe:')}{C.END} {destino} {T('(não sobrescrevi).')}")
    else:
        destino.parent.mkdir(parents=True, exist_ok=True)
        # usa a Action desta versão principal (ex: @v5): atualizações 5.x chegam sozinhas
        modelo = WORKFLOW_TEMPLATE_EN if _LANG == "en" else WORKFLOW_TEMPLATE
        destino.write_text(modelo.replace("{major}", __version__.split(".", 1)[0]), encoding="utf-8")
        criados.append(str(destino))
    for c in criados:
        log(f"{C.GREEN}{T('Criado:')}{C.END} {c}")
    if criados:
        log(T("Faça commit desses arquivos e dê push: o GitHub passa a rodar o gate sozinho."))
    return 0


# =========================================================================== #
# Arquivo de configuração (security_gate.toml)
# =========================================================================== #
CONFIG_TEMPLATE = """\
# security_gate.toml — configuração do Security Gate deste projeto.
# Fica na raiz do projeto e é lido automaticamente.
# Opções passadas na linha de comando têm prioridade sobre este arquivo.

[gate]
# Idioma das mensagens: "pt" (padrão) ou "en" (inglês)
# lang = "en"

# Severidades que REPROVAM: INFO, LOW, MEDIUM, HIGH, CRITICAL
fail_on = ["HIGH", "CRITICAL"]

# Quais scanners rodar (apague a linha para rodar todos os instalados)
# Opções: custom, bandit, pip-audit, osv-scanner, gitleaks, semgrep
# scanners = ["custom", "bandit", "osv-scanner", "gitleaks"]

# Pastas ignoradas. true = lista padrão (venv, node_modules, .git, ...)
exclude = true
# exclude = ["venv", "dados_teste"]

# Relatórios gerados a cada execução (deixe "" para não gerar)
report_md = ""
report_json = ""
report_html = ""   # ex: "relatorio_seguranca.html"
sarif = ""         # ex: "security_gate.sarif" (VS Code / GitHub Security)
ai_prompt = ""

# Mostrar só o resultado final
quiet = false

# Juntar o mesmo problema apontado por scanners diferentes (mesma linha)
group = true

# Pular arquivos que o .gitignore ignora (backups, .env, dados locais...)
gitignore = true

# Código em examples/, samples/, demo/, tutorial/ não é o app: os achados
# de lá só avisam (LOW), como em arquivo de teste. Segredo vazado continua grave.
exclude_examples = true

# Tempo máximo de cada scanner, em segundos
timeout = 300

# O semgrep roda também as regras de fluxo de dado do gate
# (dado da requisição chegando em SQL, shell, arquivo, URL...)
semgrep_taint = true

# Dependência vulnerável que está sendo explorada de verdade sobe de gravidade:
# na lista KEV da CISA vira CRITICAL; EPSS (chance de exploração em 30 dias)
# a partir de epss_threshold vira pelo menos HIGH. Consulta a internet (cache de 1 dia).
exploit_intel = true
epss_threshold = 0.1

# Quantos scanners rodam ao mesmo tempo (1 = um por vez). Padrão: todos juntos.
# jobs = 4

# Modo estrito: se um scanner der erro ou estourar o tempo, REPROVA
strict = false

# Baseline: problemas antigos que não reprovam. Crie com --baseline-create.
# Se o arquivo security_gate_baseline.json existir na raiz, ele é usado sozinho.
# baseline = "security_gate_baseline.json"

# Exceções (falsos alarmes já analisados). Formatos:
#   "B101"              -> ignora a regra no projeto todo
#   "SG001:app.py"      -> ignora só nesse arquivo
#   "SG001:app.py:12"   -> ignora só nessa linha
# Com validade: depois da data a exceção deixa de valer e o achado volta a contar
#   "SG001:app.py until=2027-03-01 owner=vitor"
#   { rule = "SG001:app.py", until = 2027-03-01, owner = "vitor", reason = "..." }
# Dica: para um caso só, prefira o comentário na linha:
#   # gate: ignore SG001 until=2027-03-01 owner=vitor (motivo)
ignore = []

[custom]
# Desligar regras próprias específicas (veja: python security_gate.py --list-rules)
disable = []

[supabase]
# Teste ao vivo (só com --supabase-live): o gate entra no seu projeto como
# um visitante qualquer, com a chave anon, e vê o que consegue LER.
# Não grava nada. A URL e a chave também podem vir do .env do projeto
# (SUPABASE_URL e SUPABASE_ANON_KEY, com ou sem NEXT_PUBLIC_/VITE_).
# url = "https://xxxx.supabase.co"
# Tabelas e buckets que são públicos de propósito (não viram achado)
public_tables = []
public_buckets = []
"""

CONFIG_TEMPLATE_EN = """\
# security_gate.toml — Security Gate settings for this project.
# It lives at the project root and is read automatically.
# Command-line options take precedence over this file.

[gate]
# Message language: "pt" (Portuguese, default) or "en"
lang = "en"

# Severities that FAIL the gate: INFO, LOW, MEDIUM, HIGH, CRITICAL
fail_on = ["HIGH", "CRITICAL"]

# Which scanners to run (delete the line to run every installed one)
# Options: custom, bandit, pip-audit, osv-scanner, gitleaks, semgrep
# scanners = ["custom", "bandit", "osv-scanner", "gitleaks"]

# Folders to skip. true = default list (venv, node_modules, .git, ...)
exclude = true
# exclude = ["venv", "test_data"]

# Reports written on every run (leave "" to skip)
report_md = ""
report_json = ""
report_html = ""   # e.g. "security_report.html"
sarif = ""         # e.g. "security_gate.sarif" (VS Code / GitHub Security)
ai_prompt = ""

# Show only the final result
quiet = false

# Merge the same issue reported by different scanners (same line)
group = true

# Skip files ignored by .gitignore (backups, .env, local data...)
gitignore = true

# Code in examples/, samples/, demo/, tutorial/ is not the app: findings
# there only warn (LOW), like in test files. Leaked secrets stay severe.
exclude_examples = true

# Time limit for each scanner, in seconds
timeout = 300

# semgrep also runs the gate's data-flow rules
# (request data reaching SQL, shell, files, URLs...)
semgrep_taint = true

# A vulnerable dependency that is being exploited in the wild goes up in severity:
# on the CISA KEV list it becomes CRITICAL; an EPSS (chance of exploitation in
# 30 days) of epss_threshold or more makes it at least HIGH. Uses the internet (1-day cache).
exploit_intel = true
epss_threshold = 0.1

# How many scanners run at the same time (1 = one at a time). Default: all together.
# jobs = 4

# Strict mode: if a scanner errors or times out, the gate FAILS
strict = false

# Baseline: known issues that don't fail. Create it with --baseline-create.
# If security_gate_baseline.json exists at the root, it is used automatically.
# baseline = "security_gate_baseline.json"

# Exceptions (false alarms already reviewed). Formats:
#   "B101"              -> ignore the rule in the whole project
#   "SG001:app.py"      -> ignore it only in this file
#   "SG001:app.py:12"   -> ignore it only on this line
# With an expiry date: after it the exception stops working and the finding counts again
#   "SG001:app.py until=2027-03-01 owner=vitor"
#   { rule = "SG001:app.py", until = 2027-03-01, owner = "vitor", reason = "..." }
# Tip: for a single case, prefer a comment on the line:
#   # gate: ignore SG001 until=2027-03-01 owner=vitor (reason)
ignore = []

[custom]
# Turn off specific built-in rules (see: python security_gate.py --list-rules)
disable = []

[supabase]
# Live test (only with --supabase-live): the gate visits your project as an
# anonymous visitor, with the anon key, and checks what it can READ.
# It writes nothing. The URL and key can also come from the project's .env
# (SUPABASE_URL and SUPABASE_ANON_KEY, with or without NEXT_PUBLIC_/VITE_).
# url = "https://xxxx.supabase.co"
# Tables and buckets that are public on purpose (not reported)
public_tables = []
public_buckets = []
"""

WORKFLOW_TEMPLATE_EN = """\
# Security Gate — runs on every push/pull request on GitHub.
# Created by: security-gate --init-ci --lang en
#
# Uses the Security Gate Action, which does everything:
#   1. installs the gate and the scanners
#   2. runs it and shows the summary on the run page
#   3. uploads the SARIF to the Security tab and keeps the reports
#   4. fails the check if the gate FAILS
# Action options: https://github.com/vitorricardinho-del/security-gate#github-actions
#
# GitHub "Security" tab: free on PUBLIC repositories. On PRIVATE repositories
# it needs GitHub Code Security (paid) — without it, the SARIF upload only
# shows a warning and everything else works.

name: Security Gate

on:
  push:
    branches: [main, master]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write   # to upload the SARIF to the Security tab

jobs:
  security-gate:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - name: Check out the code
        uses: actions/checkout@v7

      - name: Security Gate
        uses: vitorricardinho-del/security-gate@v{major}
        with:
          lang: en
          # fail-on: HIGH CRITICAL      # default: the one in security_gate.toml
          # args: --strict              # any security-gate option
"""


def load_config(target: str, explicit: str | None) -> tuple[dict, str]:
    """Lê o security_gate.toml. Retorna (config, caminho) ou ({}, '')."""
    caminho = Path(explicit) if explicit else Path(target) / CONFIG_NAME
    if not caminho.exists():
        if explicit:
            print(f"{C.YELLOW}{T('aviso:')}{C.END} " + T("arquivo de configuração não encontrado: {arquivo}",
                                           arquivo=caminho))
        return {}, ""
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:
        try:
            import tomli as tomllib  # type: ignore
        except ModuleNotFoundError:
            print(f"{C.YELLOW}{T('aviso:')}{C.END} " + T("seu Python não lê .toml (precisa 3.11+ ou "
                                           "'pip install tomli'). Ignorando {arquivo}.",
                                           arquivo=caminho.name))
            return {}, ""
    try:
        # utf-8-sig: aceita o arquivo salvo com BOM (comum no Windows)
        return tomllib.loads(caminho.read_text(encoding="utf-8-sig")), str(caminho)
    except Exception as e:  # noqa: BLE001
        print(f"{C.YELLOW}{T('aviso:')}{C.END} " + T("erro lendo {arquivo}: {erro}. Ignorando.",
                                       arquivo=caminho, erro=e))
        return {}, ""


def init_config(target: str) -> int:
    destino = Path(target) / CONFIG_NAME
    if destino.exists():
        print(f"{C.YELLOW}{T('Já existe:')}{C.END} {destino} {T('(não sobrescrevi).')}")
        return 0
    destino.write_text(CONFIG_TEMPLATE_EN if _LANG == "en" else CONFIG_TEMPLATE, encoding="utf-8")
    print(f"{C.GREEN}{T('Criado:')}{C.END} {destino}")
    return 0


def list_rules() -> int:
    print(f"{C.BOLD}{T('Regras próprias (scanner custom):')}{C.END}\n")
    for rid in sorted(RULE_INFO):
        sev, msg = RULE_INFO[rid]
        cwe, owasp = RULE_CWE.get(rid, ("", ""))
        print(f"  {rid}  [{sev:<8}]  {cwe:<9} {owasp:<9} {T(msg)}")
    print(f"\n{C.BOLD}{T('Regras de fluxo de dado (rodam dentro do semgrep):')}{C.END}\n")
    sev_semgrep = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for r in TAINT_RULES:
        cwe = r["metadata"]["cwe"]
        print(f"  {r['id']:<22}  [{sev_semgrep[r['severity']]:<8}]  {cwe:<9} "
              f"{CWE_OWASP.get(cwe, ''):<9} {T(r['message'])}")
    print("\n" + T("CWE: cwe.mitre.org · OWASP: Top 10 2021 (owasp.org/Top10)"))
    print(T("Desligar todas: --no-taint ou semgrep_taint = false no security_gate.toml"))
    print("\n" + T("Para desligar uma: no security_gate.toml, [custom] disable = [\"SG006\"]"))
    print(T("Para ignorar um caso só: comentário na linha  # gate: ignore SG001 (motivo)"))
    return 0


# =========================================================================== #
# Auto-teste: valida a lógica sem precisar dos scanners externos
# =========================================================================== #
def self_test() -> int:
    global _QUIET
    quiet_antes = _QUIET
    _QUIET = True  # esconde o progresso dos runs internos do teste
    try:
        return _self_test_body()
    finally:
        _QUIET = quiet_antes


def _self_test_body() -> int:
    print(f"{C.CYAN}== AUTO-TESTE v{__version__} (sem scanners externos) =={C.END}\n")

    def ok(msg):
        print(f"{C.GREEN}ok{C.END}  {msg}")

    # --- política / dedupe / exceções -------------------------------------- #
    leves = [Finding("bandit", "LOW", "uso de assert", "app.py", 10, "B101"),
             Finding("semgrep", "MEDIUM", "cookie sem flag secure", "views.py", 42)]
    assert apply_policy(leves, DEFAULT_FAIL_ON) is True
    ok("1: achados leves com política HIGH/CRITICAL -> PASSOU")
    graves = leves + [Finding("gitleaks", "CRITICAL", "API key no código",
                              "app.py", 3, "generic-api-key")]
    assert apply_policy(graves, DEFAULT_FAIL_ON) is False
    ok("2: um CRITICAL -> REPROVOU")
    assert apply_policy(leves, ["MEDIUM", "HIGH", "CRITICAL"]) is False
    ok("3: política rígida barra MEDIUM -> REPROVOU")
    assert len(dedupe(graves + [graves[-1]])) == len(graves)
    ok("4: achados repetidos são removidos")
    m, r = apply_ignore(graves, ["generic-api-key:app.py"])
    assert r == 1 and apply_policy(m, DEFAULT_FAIL_ON) is True
    m, r = apply_ignore(graves, ["generic-api-key:outro.py"])
    assert r == 0
    m, r = apply_ignore(graves, ["B101:app.py:10"])
    assert r == 1
    ok("5: lista de exceções (regra / regra:arquivo / regra:arquivo:linha)")

    # --- regras próprias num projeto falso --------------------------------- #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "app.py").write_text(
            "import os\n"
            "from flask import Flask, render_template_string\n"
            "from flask_cors import CORS\n"
            "app = Flask(__name__)\n"
            "app.secret_key = 'minha-chave-secreta'\n"
            "CORS(app)\n"
            "supabase = create_client('https://abc.supabase.co', 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.x')\n"
            "GEMINI = 'AIzaSyA1234567890abcdefghijklmnopqrstuv'\n"  # gate: ignore gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
            "@app.route('/admin/painel')\n"
            "def painel():\n"
            "    cur.execute(f\"SELECT * FROM u WHERE id = {id}\")\n"
            "    return render_template_string('<p>' + nome + '</p>')\n"
            "@app.route('/admin/ok')\n"
            "@login_required\n"
            "def ok_admin():\n"
            "    return 'ok'\n"
            "# app.run(debug=True)  <- comentário não conta\n"
            "if __name__ == '__main__':\n"
            "    app.run(host='0.0.0.0', debug=True)\n",
            encoding="utf-8")
        payload = base64.urlsafe_b64encode(b'{"role":"service_role"}').decode().rstrip("=")
        (t / "static").mkdir()
        (t / "static" / "main.js").write_text(
            f"const key = 'eyJhbGciOiJIUzI1NiJ9.{payload}.assinatura';\n", encoding="utf-8")
        (t / "templates").mkdir()
        (t / "templates" / "index.html").write_text("<div>{{ texto|safe }}</div>\n",
                                                    encoding="utf-8")
        (t / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (t / "venv").mkdir()
        (t / "venv" / "lixo.py").write_text("app.run(debug=True)\n", encoding="utf-8")

        achados = run_custom(ScanContext(root=str(t)))
        regras = {f.rule for f in achados}
        esperadas = {"SG001", "SG002", "SG003", "SG004", "SG005", "SG007",
                     "SG010", "SG011", "SG013", "SG014", "SG015"}
        faltando = esperadas - regras
        assert not faltando, f"regras não dispararam: {faltando}"
        ok(f"6: regras próprias detectaram {len(esperadas)} tipos de problema")

        sg001 = [f for f in achados if f.rule == "SG001"]
        assert len(sg001) == 1 and sg001[0].line == 19, sg001
        ok("7: linha comentada ignorada e pasta venv ignorada")

        sg015 = [f for f in achados if f.rule == "SG015"]
        assert len(sg015) == 1 and sg015[0].line == 9
        ok("8: rota /admin sem login detectada; rota com @login_required liberada")

        assert "SG006" not in regras
        ok("9: render_template_string grave não duplicado como aviso médio")

        (t / ".gitignore").write_text("venv/\n.env\n", encoding="utf-8")
        _CUSTOM_DISABLED.add("SG001")
        try:
            regras2 = {f.rule for f in run_custom(ScanContext(root=str(t)))}
        finally:
            _CUSTOM_DISABLED.discard("SG001")
        assert "SG014" not in regras2 and "SG001" not in regras2
        ok("10: .env no .gitignore libera SG014; disable desliga regra")

        (t / CONFIG_NAME).write_text(CONFIG_TEMPLATE.replace(
            'ignore = []', 'ignore = ["SG011"]'), encoding="utf-8")
        cfg, caminho = load_config(str(t), None)
        if caminho:
            assert cfg["gate"]["exclude"] is True and cfg["gate"]["ignore"] == ["SG011"]
            assert cfg["gate"]["timeout"] == 300 and cfg["gate"]["strict"] is False
            ok("11: security_gate.toml lido corretamente")
        else:
            print(f"{C.YELLOW}--{C.END}  11: pulado (Python sem suporte a .toml)")

    # --- osv-scanner (saída simulada) -------------------------------------- #
    osv_fake = {"results": [
        {"source": {"path": "projeto/package-lock.json", "type": "lockfile"},
         "packages": [{"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                       "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm",
                                            "summary": "Command Injection in lodash"}],
                       "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"],
                                   "max_severity": "7.2"}]}]},
        {"source": {"path": "projeto/requirements.txt", "type": "lockfile"},
         "packages": [{"package": {"name": "flask", "version": "0.12", "ecosystem": "PyPI"},
                       "vulnerabilities": [{"id": "PYSEC-2019-179",
                                            "database_specific": {"severity": "MODERATE"}}]}]},
        {"source": {"path": "projeto/node_modules/x/package-lock.json"},
         "packages": [{"package": {"name": "y"}, "vulnerabilities": [{"id": "Z"}]}]},
    ]}
    osv = parse_osv_json(osv_fake, ["node_modules"])
    assert len(osv) == 2, osv
    assert osv[0].severity == "HIGH" and osv[0].rule == "GHSA-35jh-r3h4-6jhm"
    assert osv[1].severity == "MEDIUM"
    ok("12: saída do osv-scanner interpretada (CVSS e severidade GitHub)")

    # --- saídas ------------------------------------------------------------ #
    res = GateResult(findings=sorted(graves, key=_sort_key),
                     ran=["custom", "bandit"], target="meu_projeto",
                     fail_on=DEFAULT_FAIL_ON, timestamp="2026-01-01T00:00:00")
    res.passed = apply_policy(res.findings, res.fail_on)
    assert to_dict(res)["resultado"] == "REPROVOU"
    assert "✘ REPROVOU" in to_markdown(res)
    assert "PROBLEMAS BLOQUEANTES (1)" in to_ai_prompt(res)
    ok("13: relatórios JSON / Markdown / prompt para IA")

    # =================== NOVIDADES DA v4 =================================== #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / ".gitignore").write_text(".env\n", encoding="utf-8")
        (t / "app.py").write_text(
            "import os\n"
            "app.secret_key = 'chave-antiga'\n"
            "app.run(debug=True)\n", encoding="utf-8")
        ctx = ScanContext(root=str(t))

        # --- baseline -------------------------------------------------------- #
        antes = run_gate(ctx, DEFAULT_FAIL_ON, ["custom"])
        assert not antes.passed and len(antes.findings) == 2
        cache = LineCache(str(t))
        arq_base = t / BASELINE_NAME
        save_baseline(str(arq_base), antes.findings, cache)
        base = load_baseline(str(arq_base))

        # mesma coisa, só que com linhas novas no topo (números de linha mudam)
        (t / "app.py").write_text(
            "# comentário novo\n"
            "import sys\n"
            "import os\n"
            "app.secret_key = 'chave-antiga'\n"
            "app.run(debug=True)\n", encoding="utf-8")
        depois = run_gate(ctx, DEFAULT_FAIL_ON, ["custom"], baseline=base)
        assert depois.passed and depois.baseline_count == 2 and not depois.findings
        ok("14: baseline reconhece problemas antigos mesmo com a linha mudando de lugar")

        (t / "novo.py").write_text("cur.execute(f\"SELECT {x}\")\n", encoding="utf-8")
        com_novo = run_gate(ctx, DEFAULT_FAIL_ON, ["custom"], baseline=base)
        assert not com_novo.passed and [f.rule for f in com_novo.findings] == ["SG004"]
        ok("15: baseline deixa passar o antigo e REPROVA só o problema novo")

        (t / "novo.py").unlink()
        (t / "app.py").write_text("import os\napp.run(debug=True)\n", encoding="utf-8")
        corrigido = run_gate(ctx, DEFAULT_FAIL_ON, ["custom"], baseline=base)
        assert corrigido.passed and corrigido.baseline_resolved == 1
        ok("16: baseline avisa quantos problemas antigos já foram corrigidos")

        # --- # gate: ignore -------------------------------------------------- #
        (t / "app.py").write_text(
            "import os\n"
            "app.secret_key = 'teste'  # gate: ignore SG002 (só no ambiente de teste)\n"
            "# gate: ignore SG001 -- servidor local\n"
            "app.run(debug=True)\n"
            "cur.execute(f\"SELECT {x}\")  # gate: ignore SG002\n", encoding="utf-8")
        r = run_gate(ctx, DEFAULT_FAIL_ON, ["custom"])
        assert r.inline_ignored == 2, r.inline_ignored
        assert [f.rule for f in r.findings] == ["SG004"]
        ok("17: '# gate: ignore' na linha e na linha de cima; regra errada não ignora")

    # --- modo --changed (git) ---------------------------------------------- #
    if tool_available("git"):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            g = ["git", "-c", "user.name=gate", "-c", "user.email=gate@teste",
                 "-c", "core.autocrlf=false", "-C", str(t)]
            _run(g + ["init", "-q"], 60)
            (t / ".gitignore").write_text(".env\n", encoding="utf-8")
            (t / "velho.py").write_text("app.run(debug=True)\n", encoding="utf-8")
            _run(g + ["add", "-A"], 60)
            _run(g + ["commit", "-q", "-m", "inicial"], 60)
            (t / "novo.py").write_text("app.secret_key = 'abcd1234'\n", encoding="utf-8")
            (t / "pasta com espaço").mkdir()
            (t / "pasta com espaço" / "ação.py").write_text(
                "cur.execute(f\"SELECT {x}\")\n", encoding="utf-8")
            alterados = git_changed_files(str(t), "HEAD", [])
            assert alterados == ["novo.py", "pasta com espaço/ação.py"], alterados
            ctx = ScanContext(root=str(t), changed=alterados)
            r = run_gate(ctx, DEFAULT_FAIL_ON, ["custom"])
            assert {f.rule for f in r.findings} == {"SG002", "SG004"}, r.findings
            ok("18: --changed analisa só arquivos novos/alterados (inclui acento e espaço)")
    else:
        print(f"{C.YELLOW}--{C.END}  18: pulado (git não instalado)")

    # --- paralelo + tempo limite + modo estrito ----------------------------- #
    def _lento(ctx):
        _run([sys.executable, "-c", "import time; time.sleep(10)"], ctx.timeout)
        return []

    def _rapido(ctx):
        return [Finding("rapido", "LOW", "aviso qualquer", "", 0, "X1")]

    def _pula(ctx):
        raise ScannerSkip("nada pra fazer")

    originais = dict(SCANNERS)
    try:
        SCANNERS["_lento"] = (None, _lento)
        SCANNERS["_rapido"] = (None, _rapido)
        SCANNERS["_pula"] = (None, _pula)
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=tmp, timeout=1)
            t0 = time.perf_counter()
            r = run_gate(ctx, DEFAULT_FAIL_ON, ["_lento", "_rapido", "_pula"])
            dur = time.perf_counter() - t0
            assert dur < 8, dur
            assert r.ran == ["_rapido"] and any("_lento" in x for x in r.failed)
            assert any("_pula" in x for x in r.skipped)
            assert r.passed is True
            ok(f"19: scanners em paralelo; o travado foi cortado no tempo limite ({dur:.1f}s)")
            r2 = run_gate(ctx, DEFAULT_FAIL_ON, ["_lento", "_rapido"], strict=True)
            assert r2.passed is False and r2.strict_failed
            assert "não conseguiram rodar" in to_ai_prompt(r2)
            ok("20: modo estrito reprova quando um scanner falha")
    finally:
        SCANNERS.clear()
        SCANNERS.update(originais)

    # =================== NOVIDADES DA v5 =================================== #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "pasta com espaço").mkdir()
        (t / "pasta com espaço" / "ação.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
        achados = [
            Finding("custom", "CRITICAL", "Chave de API no código", "pasta com espaço/ação.py",
                    2, "SG011", "Revogue a chave."),
            Finding("custom", "MEDIUM", "Chave de API no código", "pasta com espaço/ação.py",
                    1, "SG011"),
            Finding("pip-audit", "HIGH", "flask 0.12: PYSEC-1 — dependência vulnerável",
                    "(ambiente)", 0, "PYSEC-1"),
            Finding("bandit", "LOW", '<script>alert("xss")</script> "onmouseover=alert(1)',
                    "app.py", 0, "B999"),
        ]
        res = GateResult(findings=sorted(achados, key=_sort_key), ran=["custom", "pip-audit", "bandit"],
                         target=str(t), fail_on=DEFAULT_FAIL_ON,
                         timestamp="2026-01-01T00:00:00", total_seconds=1.25)
        res.passed = apply_policy(res.findings, res.fail_on)

        # --- SARIF -------------------------------------------------------------- #
        sarif = json.loads(json.dumps(to_sarif(res)))
        assert sarif["version"] == "2.1.0" and len(sarif["runs"]) == 3
        for run in sarif["runs"]:
            regras = run["tool"]["driver"]["rules"]
            for r_ in run["results"]:
                assert regras[r_["ruleIndex"]]["id"] == r_["ruleId"]
                assert r_["level"] in ("error", "warning", "note")
        custom = next(r for r in sarif["runs"] if r["tool"]["driver"]["name"] == "security-gate/custom")
        assert len(custom["tool"]["driver"]["rules"]) == 1                       # regra única
        assert custom["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "9.5"
        loc = custom["results"][0]["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "pasta%20com%20espa%C3%A7o/a%C3%A7%C3%A3o.py"
        assert loc["region"]["startLine"] in (1, 2)
        pip = next(r for r in sarif["runs"] if "pip-audit" in r["tool"]["driver"]["name"])
        assert "locations" not in pip["results"][0]                               # (ambiente)
        bandit_run = next(r for r in sarif["runs"] if "bandit" in r["tool"]["driver"]["name"])
        assert "region" not in bandit_run["results"][0]["locations"][0]["physicalLocation"]
        vazio = to_sarif(GateResult(target=str(t)))
        assert len(vazio["runs"]) == 1 and vazio["runs"][0]["results"] == []
        ok("21: SARIF 2.1.0 válido (uma execução por ferramenta, caminhos com acento/espaço)")

        # --- HTML --------------------------------------------------------------- #
        pagina = to_html(res)
        assert "<script>alert" not in pagina and "&lt;script&gt;alert" in pagina
        assert 'onmouseover=alert(1)"' not in pagina
        assert pagina.count('class="brow"') == 5 and pagina.count('class="f"') == 4
        assert "REPROVOU" in pagina and "Crítico (1)" in pagina
        assert "http" not in pagina.split("<style>")[1].split("</style>")[0]   # sem nada externo
        limpo = GateResult(target=str(t), ran=["custom"], fail_on=DEFAULT_FAIL_ON)
        assert "PASSOU" in to_html(limpo) and "Nenhum achado" in to_html(limpo)
        ok("22: relatório HTML gerado; texto malicioso dos achados não vira código")

        # --- GitHub Actions ----------------------------------------------------- #
        proj = t / "proj"
        proj.mkdir()
        init_ci(str(proj))
        wf = proj / WORKFLOW_PATH
        assert wf.exists() and not (proj / "security_gate.py").exists()  # a Action instala o gate
        acao = f"vitorricardinho-del/security-gate@v{__version__.split('.', 1)[0]}"
        assert acao in wf.read_text(encoding="utf-8")
        try:
            import yaml  # type: ignore
            dados = yaml.safe_load(wf.read_text(encoding="utf-8"))
            passos = dados["jobs"]["security-gate"]["steps"]
            assert any(p.get("uses") == acao for p in passos)
            validado = "YAML válido"
        except ModuleNotFoundError:
            validado = "YAML não validado (sem PyYAML)"
        wf.write_text("# meu workflow\n", encoding="utf-8")
        init_ci(str(proj))
        assert wf.read_text(encoding="utf-8") == "# meu workflow\n"
        ok(f"23: workflow do GitHub Actions criado; não sobrescreve o existente ({validado})")

    # --- SQL do Supabase: RLS --------------------------------------------- #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "001.sql").write_text(
            "create table notas (id int);\ncreate table fotos (txt text default 'a;b');\n"
            "create policy p on fotos for insert to anon with check (true);\n", encoding="utf-8")
        (t / "002.sql").write_text("alter table fotos enable row level security;\n",
                                   encoding="utf-8")
        achados = [(f.rule, f.line) for f in run_custom(ScanContext(root=str(t)))]
        assert sorted(achados) == [("SG023", 1), ("SG025", 3)], achados
        ok("24: SQL: tabela sem RLS e policy aberta; RLS ligado em outra migração vale")

    # --- front-end: XSS, SRI e .min.js ------------------------------------ #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "app.js").write_text("el.innerHTML = '';\nel.innerHTML = resposta.texto;\n",
                                  encoding="utf-8")
        (t / "base.html").write_text(
            '<script src="https://cdn.jsdelivr.net/npm/x@1/x.js"></script>\n', encoding="utf-8")
        (t / "lib.min.js").write_text("a.innerHTML=b;eval(c)\n", encoding="utf-8")
        achados = sorted((f.rule, f.file, f.line) for f in run_custom(ScanContext(root=str(t))))
        assert achados == [("SG033", "app.js", 2), ("SG038", "base.html", 1)], achados
        ok("25: front-end: innerHTML com dado, script de CDN sem SRI; .min.js não gera ruído")

    # --- infraestrutura: Dockerfile e GitHub Actions ---------------------- #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "Dockerfile").write_text("FROM python:3.12-slim\nENV API_KEY=abc123\n",
                                      encoding="utf-8")
        wf = t / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("jobs:\n  t:\n    steps:\n"
                                   "      - run: echo ${{ github.event.issue.title }}\n",
                                   encoding="utf-8")
        achados = sorted((f.rule, f.line) for f in run_custom(ScanContext(root=str(t))))
        assert achados == [("SG042", 1), ("SG043", 2), ("SG048", 4)], achados
        ok("26: infra: container como root, segredo no ENV, injeção no GitHub Actions")

    # --- regras de fluxo de dado (semgrep): formato e leitura do resultado - #
    regras = json.loads(semgrep_taint_yaml())["rules"]
    assert len(regras) == len(TAINT_RULE_IDS) >= 15, "ids de regra repetidos"
    for r in regras:
        assert r["mode"] == "taint" and r["pattern-sources"] and r["pattern-sinks"], r["id"]
        assert r["metadata"]["fix"] and r["severity"] in ("ERROR", "WARNING"), r["id"]
    lido = parse_semgrep_json({"results": [{
        "check_id": "tmp.sg_taint_ab12.sg-taint-py-sqli", "path": "app.py", "start": {"line": 7},
        "extra": {"severity": "ERROR", "message": "SQL injection: x",
                  "metadata": {"fix": "Use parâmetros", "source": "security-gate"}}}]})
    assert [(f.rule, f.severity, f.line, f.fix) for f in lido] == [
        ("sg-taint-py-sqli", "HIGH", 7, "Use parâmetros")], lido
    assert issue_category(lido[0]) == "sql-injection"
    ok("27: semgrep: regras de fluxo de dado bem formadas e id curto no relatório")

    # --- Supabase ao vivo: chave e nomes (sem rede) ------------------------ #
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "app.js").write_text("supabase.from('posts');\nsupabase.storage.from('fotos');\n",
                                  encoding="utf-8")
        (t / "001.sql").write_text("create table perfis (id int);\n", encoding="utf-8")
        tabelas, buckets = supabase_nomes_no_projeto(ScanContext(root=str(t)))
        assert (tabelas, buckets) == ({"posts", "perfis"}, {"fotos"}), (tabelas, buckets)
        try:
            run_supabase_live(ScanContext(root=str(t), supabase_url="https://x.supabase.co",
                                          supabase_key="sb_secret_x"))
            raise AssertionError("aceitou a chave secreta")
        except ScannerError:
            pass
    ok("28: Supabase ao vivo: acha tabelas/buckets no projeto e recusa a chave secreta")

    # --- idioma: --lang en traduz no fim, sem mudar o original ------------- #
    msg = M("segredo exposto: {regra}", regra="aws") + M(" (indireta)")
    set_lang("en")
    try:
        assert T("PASSOU") == "PASSED" and traduzir(msg) == "exposed secret: aws (transitive)"
    finally:
        set_lang("pt")
    assert str(msg) == "segredo exposto: aws (indireta)" and T("PASSOU") == "PASSOU"
    ok("29: idioma: inglês traduz mensagens montadas; português continua o padrão")

    # --- v5.14: menos alarme falso (SG033, examples/, bcrypt comentado) ---- #
    with tempfile.TemporaryDirectory() as d:
        t = Path(d)
        (t / "base.html").write_text(
            "<script>\n"
            "a.innerHTML = '<img src=\"{{ url_for('static', filename='x.gif') }}\">';\n"
            "b.innerHTML =\n  '<p>fixo</p>';\n"
            "c.innerHTML =\n  dado;\n"
            "</script>\n", encoding="utf-8")
        (t / "examples").mkdir()
        (t / "examples" / "app.py").write_text("import os\nos.system(f'ls {x}')\n", encoding="utf-8")
        achados = run_custom(ScanContext(root=str(t)))
        assert [f.line for f in achados if f.rule == "SG033"] == [5], achados
        assert [f.severity for f in achados if f.rule == "SG016"] == ["LOW"], achados
        achados = run_custom(ScanContext(root=str(t), examples_low=False))
        assert [f.severity for f in achados if f.rule == "SG016"] == ["HIGH"], achados
    bcrypt = "generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash"
    sem = parse_semgrep_json({"results": [
        {"check_id": bcrypt, "path": "a.js", "start": {"line": 1},
         "extra": {"severity": "ERROR", "lines": "// $2a$10$abcdefghijklmnopqrstuv"}},
        {"check_id": bcrypt, "path": "a.js", "start": {"line": 2},
         "extra": {"severity": "ERROR", "lines": "h = '$2a$10$abcdefghijklmnopqrstuv'"}}]})
    assert [f.line for f in sem] == [2], sem
    ok("30: menos alarme falso: SG033 com texto fixo, examples/ só avisa, bcrypt em comentário")

    # --- resultado INCOMPLETO e view do Supabase sem security_invoker ------- #
    res = GateResult(failed=["semgrep (erro)"], nada_rodou=True)
    assert res.incompleto() and "INCOMPLETO" in to_markdown(res) and "PASSOU" not in to_html(res)
    with tempfile.TemporaryDirectory() as d:
        t = Path(d)
        (t / "001.sql").write_text(
            "create table n (id int);\nalter table n enable row level security;\n"
            "create view a as select * from n;\ncreate view b as select * from n;\n", encoding="utf-8")
        (t / "002.sql").write_text("alter view a set (security_invoker = true);\n", encoding="utf-8")
        achados = run_custom(ScanContext(root=str(t)))
        assert [(f.rule, f.line) for f in achados] == [("SG056", 4)], achados
    ok("31: scanner com erro vira INCOMPLETO; view sem security_invoker (SG056)")

    print(f"\n{C.GREEN}Todos os testes passaram.{C.END}")
    return 0


# =========================================================================== #
# Tradução para inglês (--lang en). Chave = texto original em português.
# Os {campos} precisam ser os mesmos dos dois lados (o teste confere).
# =========================================================================== #
_EN: dict[str, str] = {
    # --- resultado e relatório no terminal ---------------------------------- #
    "RESULTADO:": "RESULT:",
    "PASSOU": "PASSED",
    "Policy do RLS baseada em user_metadata (o usuário edita)":
        "RLS policy based on user_metadata (editable by the user)",
    "Policy em '{tabela}' decide a permissão por user_metadata, que o próprio usuário pode editar "
    "(ele se dá o acesso que quiser)":
        "Policy on '{tabela}' decides access by user_metadata, which users can edit themselves "
        "(they can grant themselves any access)",
    "Guarde o papel em app_metadata (só o servidor altera) ou numa tabela de perfis protegida por RLS.":
        "Store the role in app_metadata (only the server changes it) or in a profiles table "
        "protected by RLS.",
    "View materializada do Supabase aberta para a chave anon (não tem RLS)":
        "Supabase materialized view open to the anon key (it has no RLS)",
    "View materializada '{view}' no schema public: ela não tem RLS, e quem tem a chave anon pode "
    "ler tudo o que está nela":
        "Materialized view '{view}' in the public schema: it has no RLS, and anyone with the anon "
        "key may read everything in it",
    " [lê auth.users: mostra e-mail e telefone dos usuários]":
        " [reads auth.users: shows users' email and phone]",
    "Tire o acesso: revoke all on {view} from anon, authenticated; ou mude para um schema privado: "
    "alter materialized view {view} set schema private; Se ela é pública de propósito, marque: "
    "-- gate: ignore SG058":
        "Remove access: revoke all on {view} from anon, authenticated; or move it to a private "
        "schema: alter materialized view {view} set schema private; If it is public on purpose, "
        "mark it: -- gate: ignore SG058",
    "Path traversal: dado da requisição decide qual planilha do servidor é aberta.":
        "Path traversal: request data decides which server spreadsheet is opened.",
    "Use secure_filename(nome) dentro de uma pasta fixa, ou abra o arquivo enviado: "
    "load_workbook(request.files[\"f\"]).":
        "Use secure_filename(name) inside a fixed folder, or open the uploaded file: "
        "load_workbook(request.files[\"f\"]).",
    "View do Supabase sem security_invoker (passa por cima do RLS)":
        "Supabase view without security_invoker (bypasses RLS)",
    "View '{view}' sem security_invoker: ela lê as tabelas como dona e passa por cima do RLS "
    "(quem tem a chave anon pode ver todas as linhas)":
        "View '{view}' without security_invoker: it reads the tables as their owner and bypasses "
        "RLS (anyone with the anon key may see every row)",
    " [a view já filtra pelo usuário logado: confira]":
        " [the view already filters by the logged-in user: check it]",
    "Crie com: create view {view} with (security_invoker = true) as ... ou rode: alter view "
    "{view} set (security_invoker = true); (Postgres 15 ou mais novo; um create or replace view "
    "sem a opção desliga de novo). Se ela é pública de propósito, marque: -- gate: ignore SG056":
        "Create it with: create view {view} with (security_invoker = true) as ... or run: alter "
        "view {view} set (security_invoker = true); (Postgres 15 or newer; a create or replace "
        "view without the option turns it off again). If it is public on purpose, mark it: "
        "-- gate: ignore SG056",
    "REPROVOU": "FAILED",
    "RELATÓRIO DO SECURITY GATE": "SECURITY GATE REPORT",
    "Modo: {modo}": "Mode: {modo}",
    "Scanners executados: {lista}": "Scanners run: {lista}",
    "(nenhum)": "(none)",
    "Pulados: {lista}": "Skipped: {lista}",
    "Com erro: {lista}": "Failed to run: {lista}",
    "Total de achados: {n}   [{resumo}]": "Total findings: {n}   [{resumo}]",
    "Repetidos entre scanners (juntados): {n} — use --no-group para ver separado":
        "Duplicates across scanners (merged): {n} — use --no-group to see them separately",
    "Já existiam (baseline, não reprovam): {n}": "Already known (baseline, don't fail): {n}",
    "Do baseline, {n} problema(s) já foram corrigidos — rode --baseline-create para atualizar.":
        "{n} baseline issue(s) have been fixed — run --baseline-create to update it.",
    "Ignorados no código (gate: ignore): {n}": "Ignored in code (gate: ignore): {n}",
    "Em arquivos do .gitignore (não contam): {n} — use --no-gitignore para incluir":
        "In .gitignore'd files (don't count): {n} — use --no-gitignore to include them",
    "Ignorados pela lista de exceções: {n}": "Ignored by the exception list: {n}",
    "Exceções vencidas (os achados voltaram a contar): {n}":
        "Expired exceptions (their findings count again): {n}",
    "Exceções que vencem em até {d} dias: {n}": "Exceptions expiring within {d} days: {n}",
    "{onde} [{regras}] venceu em {data}": "{onde} [{regras}] expired on {data}",
    "{onde} [{regras}] data inválida: {data} (use AAAA-MM-DD)":
        "{onde} [{regras}] invalid date: {data} (use YYYY-MM-DD)",
    "{onde} [{regras}] vence em {data}": "{onde} [{regras}] expires on {data}",
    " — responsável: {nome}": " — owner: {nome}",
    "lista ignore (security_gate.toml / --ignore)": "ignore list (security_gate.toml / --ignore)",
    "reprova se houver {sevs}": "fails on {sevs}",
    " — modo estrito (scanner com erro também reprova)":
        " — strict mode (a scanner error also fails)",
    "Política: {politica}": "Policy: {politica}",
    "Tempo total: {s:.1f}s": "Total time: {s:.1f}s",
    "também apontado por: {lista}": "also reported by: {lista}",
    "Dependências vulneráveis (resumo):": "Vulnerable dependencies (summary):",
    "INCOMPLETO": "INCOMPLETE",
    "nenhum scanner terminou: nada foi conferido.": "no scanner finished: nothing was checked.",
    "nada bloqueante no que foi conferido, mas faltou uma parte.":
        "nothing blocking in what was checked, but part of it is missing.",
    "Com erro ou parcial: {lista}.": "Failed or partial: {lista}.",
    "Use --strict para reprovar nesse caso.": "Use --strict to fail in this case.",
    "parcial: {motivo}": "partial: {motivo}",
    "Nada foi conferido.": "Nothing was checked.",
    "_Nada foi conferido._": "_Nothing was checked._",
    "O security gate ficou INCOMPLETO: {motivo}": "The security gate is INCOMPLETE: {motivo}",
    "Não altere o código por causa disso: resolva o erro do scanner e rode de novo.":
        "Don't change the code because of this: fix the scanner error and run it again.",
    "pode seguir pro próximo passo.": "good to go to the next step.",
    " (modo estrito: scanner com erro)": " (strict mode: scanner error)",
    "rode sem --quiet para ver os detalhes.": "run without --quiet to see the details.",
    "corrija os pontos acima antes de seguir.": "fix the issues above before moving on.",
    ": {n} falha(s), pior {pior}": ": {n} vulnerability(ies), worst {pior}",
    " → atualize para {versao} ou mais nova": " → upgrade to {versao} or newer",
    " (indireta)": " (transitive)",
    # --- Markdown ------------------------------------------------------------ #
    "# Relatório do Security Gate": "# Security Gate Report",
    "- **Resultado:** {status}": "- **Result:** {status}",
    "- **Alvo:** `{alvo}`": "- **Target:** `{alvo}`",
    "- **Data:** {data}": "- **Date:** {data}",
    "- **Modo:** {modo}": "- **Mode:** {modo}",
    "projeto completo": "full project",
    "- **Política:** reprova se houver {sevs}": "- **Policy:** fails on {sevs}",
    " (modo estrito)": " (strict mode)",
    "- **Scanners executados:** {lista}": "- **Scanners run:** {lista}",
    "- **Pulados:** {lista}": "- **Skipped:** {lista}",
    "- **Com erro:** {lista}": "- **Failed to run:** {lista}",
    "- **Baseline:** {n} já existiam (não reprovam)": "- **Baseline:** {n} already known (don't fail)",
    "; {n} corrigidos desde então": "; {n} fixed since then",
    "- **Ignorados no código (gate: ignore):** {n}": "- **Ignored in code (gate: ignore):** {n}",
    "- **Em arquivos do .gitignore (não contam):** {n}": "- **In .gitignore'd files (don't count):** {n}",
    "- **Ignorados por exceção:** {n}": "- **Ignored by exception:** {n}",
    "- **Exceções vencidas (os achados voltaram a contar):** {n}":
        "- **Expired exceptions (their findings count again):** {n}",
    "- **Exceções que vencem em até {d} dias:** {n}": "- **Exceptions expiring within {d} days:** {n}",
    "- **Tempo total:** {s:.1f}s": "- **Total time:** {s:.1f}s",
    "## Achados": "## Findings",
    "| Severidade | Ferramenta | Regra | Local | Problema | Como corrigir |":
        "| Severity | Tool | Rule | Location | Issue | How to fix |",
    "também: {lista}": "also: {lista}",
    "## Dependências vulneráveis (resumo)": "## Vulnerable dependencies (summary)",
    "_Nenhum achado novo._": "_No new findings._",
    "_Nenhum achado._": "_No findings._",
    # --- texto para a IA ----------------------------------------------------- #
    "O security gate PASSOU. Não há problemas bloqueantes.":
        "The security gate PASSED. There are no blocking issues.",
    "Há {n} aviso(s) não bloqueante(s) que podem ser revisados depois.":
        "There are {n} non-blocking warning(s) that can be reviewed later.",
    "O security gate REPROVOU porque um ou mais scanners não conseguiram rodar (modo estrito):":
        "The security gate FAILED because one or more scanners could not run (strict mode):",
    "Verifique se a ferramenta está instalada corretamente ou aumente o tempo limite (--timeout). "
    "Não altere o código por causa disso.":
        "Check that the tool is installed correctly or raise the time limit (--timeout). "
        "Do not change the code because of this.",
    "O security gate REPROVOU este código. Corrija os problemas abaixo.":
        "The security gate FAILED this code. Fix the issues below.",
    "Regras:": "Rules:",
    "- Corrija apenas o necessário para resolver cada problema.":
        "- Change only what is needed to fix each issue.",
    "- Não altere funcionalidades que já estão funcionando.":
        "- Do not change features that already work.",
    "- Segredos (API keys, senhas) devem sair do código e ir para variáveis de ambiente (.env) "
    "— e o .env deve estar no .gitignore.":
        "- Secrets (API keys, passwords) must leave the code and go to environment variables "
        "(.env) — and .env must be in .gitignore.",
    "- Se um segredo real apareceu no código, avise que ele precisa ser revogado.":
        "- If a real secret appeared in the code, say that it must be revoked.",
    "- Só use '# gate: ignore REGRA (motivo)' se tiver CERTEZA de que é falso alarme, "
    "e explique o motivo.":
        "- Only use '# gate: ignore RULE (reason)' if you are SURE it is a false alarm, "
        "and explain why.",
    "- Entregue os arquivos alterados completos.": "- Return the changed files in full.",
    "PROBLEMAS BLOQUEANTES ({n}):": "BLOCKING ISSUES ({n}):",
    " em {local}": " at {local}",
    "(mesmo problema, também apontado por: {lista})": "(same issue, also reported by: {lista})",
    "Dica: {dica}": "Hint: {dica}",
    "AVISOS NÃO BLOQUEANTES ({n}) — corrija se for simples:":
        "NON-BLOCKING WARNINGS ({n}) — fix them if it is simple:",
    "Depois de corrigir, rode de novo:": "After fixing, run again:",
    "e repita até o resultado ser PASSOU.": "and repeat until the result is PASSED.",
    "texto para a IA corrigir": "text for the AI to fix",
    # --- HTML ---------------------------------------------------------------- #
    "Relatório do Security Gate": "Security Gate Report",
    "Crítico": "Critical",
    "Alto": "High",
    "Médio": "Medium",
    "Baixo": "Low",
    "Info": "Info",
    "Achados por gravidade: {lista}": "Findings by severity: {lista}",
    "{sev}: {n} achado(s) — {pct:.0f}% do total": "{sev}: {n} finding(s) — {pct:.0f}% of total",
    "Nenhum problema bloqueante. Pode seguir para o próximo passo.":
        "No blocking issues. Good to go to the next step.",
    "Modo estrito: um ou mais scanners não conseguiram rodar.":
        "Strict mode: one or more scanners could not run.",
    "{n} problema(s) bloqueante(s). Corrija antes de seguir.":
        "{n} blocking issue(s). Fix them before moving on.",
    "Projeto": "Project",
    "Data": "Date",
    "Modo": "Mode",
    "Política": "Policy",
    "Scanners executados": "Scanners run",
    "Pulados": "Skipped",
    "Com erro": "Failed to run",
    "{n} já existiam (não reprovam)": "{n} already known (don't fail)",
    "; {n} corrigido(s) desde então": "; {n} fixed since then",
    "Ignorados no código": "Ignored in code",
    "Em arquivos do .gitignore": "In .gitignore'd files",
    "Ignorados por exceção": "Ignored by exception",
    "Exceções vencidas": "Expired exceptions",
    "Exceções vencendo": "Expiring exceptions",
    "Achados": "Findings",
    "Bloqueantes": "Blocking",
    "Tempo total": "Total time",
    "bloqueia": "blocks",
    "Filtrar por scanner": "Filter by scanner",
    "Todos os scanners": "All scanners",
    "Buscar arquivo, regra, texto…": "Search file, rule, text…",
    "Buscar": "Search",
    "Mostrando {visiveis} de {total}": "Showing {visiveis} of {total}",
    "Nenhum achado com esses filtros.": "No findings match these filters.",
    "Nenhum achado novo.": "No new findings.",
    "Nenhum achado.": "No findings.",
    "Alguns scanners não conseguiram rodar — o resultado pode estar incompleto. "
    "Use --strict para reprovar nesses casos.":
        "Some scanners could not run — the result may be incomplete. "
        "Use --strict to fail in these cases.",
    "Achados por gravidade": "Findings by severity",
    "Detalhes da execução": "Run details",
    "Gerado pelo Security Gate — triagem automática de segurança. Não substitui revisão humana.":
        "Generated by Security Gate — automated security triage. It does not replace human review.",
    # --- progresso, avisos e erros ------------------------------------------- #
    "aviso:": "warning:",
    "erro:": "error:",
    "saiu com código {codigo}": "exited with code {codigo}",
    "scanner desconhecido '{nome}', ignorando. Opções: {opcoes}":
        "unknown scanner '{nome}', ignoring it. Options: {opcoes}",
    "não instalado": "not installed",
    "não instalado — pulando": "not installed — skipping",
    "em paralelo": "in parallel",
    "um por vez": "one at a time",
    "rodando {modo}: {lista}  (tempo limite: {s}s cada)":
        "running {modo}: {lista}  (time limit: {s}s each)",
    "pulado — {motivo}": "skipped — {motivo}",
    "tempo esgotado: {s}s": "timed out: {s}s",
    "tempo esgotado ({s}s)": "timed out ({s}s)",
    "falhou ao executar — {erro}": "failed to run — {erro}",
    "{n} achado(s) ({s:.1f}s)": "{n} finding(s) ({s:.1f}s)",
    "salvo: {arquivo}": "saved: {arquivo}",
    "nenhum arquivo .py mudou": "no .py file changed",
    "nenhuma dependência mudou": "no dependency changed",
    "sem requirements.txt nem pyproject.toml com [project] para auditar":
        "no requirements.txt or pyproject.toml with [project] to audit",
    "nenhum arquivo de dependências no projeto": "no dependency file in the project",
    "sem saída": "no output",
    "nenhum arquivo mudou": "no file changed",
    "não deu para descobrir as versões a tempo ({s}s), o que costuma ser biblioteca que não "
    "combina com outra (teste: pip install --dry-run)":
        "could not resolve the versions in time ({s}s), usually a library that conflicts with "
        "another (try: pip install --dry-run)",
    "{arquivo} tem versões que não instalam juntas":
        "{arquivo} has versions that cannot be installed together",
    "(item por link ou pasta)": "(link or folder item)",
    " e mais {n}": " and {n} more",
    "; nenhuma biblioteca tem versão exata (==) para conferir separado":
        "; no library has an exact version (==) to check separately",
    "; a consulta só das versões exatas também falhou":
        "; checking only the exact versions failed too",
    "; conferi só as {n} com versão exata (==)": "; checked only the {n} with an exact version (==)",
    "; sem conferir: {lista}": "; not checked: {lista}",
    "; as indiretas também ficaram de fora": "; transitive ones were left out too",
    "não deu para descobrir as dependências indiretas a tempo ({s}s)":
        "could not resolve the transitive dependencies in time ({s}s)",
    "; conferi só o que está escrito nos arquivos (em 'lib>=1.0', a versão 1.0) e as indiretas "
    "ficaram sem conferir":
        "; checked only what is written in the files (for 'lib>=1.0', version 1.0); transitive "
        "ones were not checked",
    "o modo --changed precisa do git instalado.": "--changed mode needs git installed.",
    "'{pasta}' não é um repositório git (rode 'git init' ou use sem --changed).":
        "'{pasta}' is not a git repository (run 'git init' or don't use --changed).",
    "referência git inválida: '{ref}'.": "invalid git reference: '{ref}'.",
    "Problemas que já existiam quando o baseline foi criado. Eles não reprovam o gate; "
    "só problemas novos reprovam.":
        "Issues that already existed when the baseline was created. They don't fail the gate; "
        "only new issues do.",
    "falta SUPABASE_URL ou a chave anon (veja --supabase-url / SUPABASE_ANON_KEY)":
        "missing SUPABASE_URL or the anon key (see --supabase-url / SUPABASE_ANON_KEY)",
    "URL do Supabase precisa ser https:// (recebi {url})": "the Supabase URL must be https:// (got {url})",
    "essa é a chave secreta (service_role), que passa por cima do RLS: o teste não vale nada "
    "com ela. Use a chave anon/publishable.":
        "this is the secret key (service_role), which bypasses RLS: the test is meaningless "
        "with it. Use the anon/publishable key.",
    "o Supabase recusou a chave (HTTP {status}): confira a chave anon e se ela é deste projeto ({url})":
        "Supabase rejected the key (HTTP {status}): check the anon key and that it belongs to "
        "this project ({url})",
    "nenhuma tabela ou bucket encontrado (nem no código, nem na API)":
        "no table or bucket found (neither in the code nor in the API)",
    "Já existe:": "Already exists:",
    "(não sobrescrevi).": "(not overwritten).",
    "Criado:": "Created:",
    "Faça commit desses arquivos e dê push: o GitHub passa a rodar o gate sozinho.":
        "Commit these files and push: GitHub will run the gate on its own.",
    "arquivo de configuração não encontrado: {arquivo}": "config file not found: {arquivo}",
    "seu Python não lê .toml (precisa 3.11+ ou 'pip install tomli'). Ignorando {arquivo}.":
        "your Python can't read .toml (needs 3.11+ or 'pip install tomli'). Ignoring {arquivo}.",
    "erro lendo {arquivo}: {erro}. Ignorando.": "error reading {arquivo}: {erro}. Ignoring it.",
    "Regras próprias (scanner custom):": "Built-in rules (custom scanner):",
    "CWE: cwe.mitre.org · OWASP: Top 10 2021 (owasp.org/Top10)":
        "CWE: cwe.mitre.org · OWASP: Top 10 2021 (owasp.org/Top10)",
    # exploração real (CISA KEV / EPSS)
    "lista vazia": "empty list",
    "CISA KEV indisponível ({erro}); usando a cópia de {data}":
        "CISA KEV unavailable ({erro}); using the copy from {data}",
    "CISA KEV indisponível ({erro})": "CISA KEV unavailable ({erro})",
    "EPSS indisponível ({erro})": "EPSS unavailable ({erro})",
    "explorada ativamente (CISA KEV)": "actively exploited (CISA KEV)",
    "explorada (CISA KEV)": "exploited (CISA KEV)",
    "EPSS {p}% de chance de exploração em 30 dias": "EPSS {p}% chance of exploitation in 30 days",
    "era {sev}": "was {sev}",
    "exploração real: {k} na lista KEV da CISA, {e} com EPSS >= {lim}%":
        "real-world exploitation: {k} on the CISA KEV list, {e} with EPSS >= {lim}%",
    "não consulta CISA KEV nem EPSS para as dependências vulneráveis":
        "do not look up CISA KEV or EPSS for vulnerable dependencies",
    "EPSS (0 a 1) a partir do qual a dependência sobe para HIGH (padrão: {p})":
        "EPSS (0 to 1) from which a dependency goes up to HIGH (default: {p})",
    "epss_threshold precisa ser um número de 0 a 1.": "epss_threshold must be a number from 0 to 1.",
    "Regras de fluxo de dado (rodam dentro do semgrep):": "Data-flow rules (run inside semgrep):",
    "Desligar todas: --no-taint ou semgrep_taint = false no security_gate.toml":
        "Turn them all off: --no-taint or semgrep_taint = false in security_gate.toml",
    'Para desligar uma: no security_gate.toml, [custom] disable = ["SG006"]':
        'To turn one off: in security_gate.toml, [custom] disable = ["SG006"]',
    "Para ignorar um caso só: comentário na linha  # gate: ignore SG001 (motivo)":
        "To ignore a single case: comment on the line  # gate: ignore SG001 (reason)",
    "{n} regras salvas em {arquivo}  (uso: semgrep scan --config {arquivo} .)":
        "{n} rules saved to {arquivo}  (usage: semgrep scan --config {arquivo} .)",
    "caminho não existe: {caminho}": "path does not exist: {caminho}",
    "severidade inválida '{sev}'. Use: {lista}": "invalid severity '{sev}'. Use: {lista}",
    "timeout/jobs precisam ser números.": "timeout/jobs must be numbers.",
    "timeout e jobs precisam ser maiores que zero.": "timeout and jobs must be greater than zero.",
    "usando configuração: {arquivo}": "using config: {arquivo}",
    "Supabase ao vivo: {url} (só leitura, chave anon)": "Supabase live: {url} (read-only, anon key)",
    "--baseline-create precisa analisar o projeto todo (não use junto com --changed).":
        "--baseline-create needs to scan the whole project (don't use it with --changed).",
    "Nenhum arquivo mudou desde '{ref}'.": "No file changed since '{ref}'.",
    "(nada para analisar).": "(nothing to scan).",
    "modo --changed: {n} arquivo(s) alterado(s) desde '{ref}'": "--changed mode: {n} file(s) changed since '{ref}'",
    "Baseline criado:": "Baseline created:",
    "{n} problema(s) registrado(s) como 'já existentes'. A partir de agora, só problemas NOVOS reprovam.":
        "{n} issue(s) recorded as 'already known'. From now on, only NEW issues fail.",
    "Atenção: scanners pulados não entraram no baseline: {lista}":
        "Note: skipped scanners are not in the baseline: {lista}",
    "usando baseline: {arquivo} ({n} problema(s) antigo(s))": "using baseline: {arquivo} ({n} known issue(s))",
    "baseline inválido ({erro}); ignorando.": "invalid baseline ({erro}); ignoring it.",
    "baseline não encontrado: {arquivo}": "baseline not found: {arquivo}",
    "só arquivos alterados desde '{ref}' ({n} arquivo(s))": "only files changed since '{ref}' ({n} file(s))",
    "Nenhum scanner terminou.": "No scanner finished.",
    "Resolva o erro acima ou aumente o tempo limite (--timeout). Código de saída: 3.":
        "Fix the error above or raise the time limit (--timeout). Exit code: 3.",
    "Nenhum scanner rodou.": "No scanner ran.",
    "Instale pelo menos um (ex: pip install bandit) ou verifique a opção --only.":
        "Install at least one (e.g. pip install bandit) or check the --only option.",
    # --- ajuda da linha de comando ------------------------------------------- #
    "ARQUIVO": "FILE",
    "PASTA": "FOLDER",
    "REGRA": "RULE",
    "SEG": "SEC",
    "CHAVE": "KEY",
    "Security Gate v{versao} — roda scanners de segurança e decide PASSOU/REPROVOU.":
        "Security Gate v{versao} — runs security scanners and decides PASSED/FAILED.",
    "pasta do projeto a escanear (padrão: pasta atual)": "project folder to scan (default: current folder)",
    "idioma das mensagens: pt (padrão) ou en. Também: SECURITY_GATE_LANG ou lang no security_gate.toml":
        "message language: pt (default) or en. Also: SECURITY_GATE_LANG or lang in security_gate.toml",
    "severidades que REPROVAM (padrão: HIGH CRITICAL)": "severities that FAIL the gate (default: HIGH CRITICAL)",
    "rodar só esses scanners (ex: --only custom bandit)": "run only these scanners (e.g. --only custom bandit)",
    "pastas a ignorar. Sozinho (sem nomes) usa a lista padrão: {lista}":
        "folders to skip. On its own (no names) uses the default list: {lista}",
    "exceções: REGRA, REGRA:arquivo ou REGRA:arquivo:linha": "exceptions: RULE, RULE:file or RULE:file:line",
    "analisa só arquivos alterados no git (padrão: desde o último commit; ex: --changed main)":
        "scan only files changed in git (default: since the last commit; e.g. --changed main)",
    "usa esse baseline (padrão: <projeto>/{nome} se existir)": "use this baseline (default: <project>/{nome} if it exists)",
    "registra os problemas atuais como 'já existentes'": "record the current issues as 'already known'",
    "ignora o baseline": "ignore the baseline",
    "tempo máximo por scanner (padrão: {s}s)": "time limit per scanner (default: {s}s)",
    "quantos scanners ao mesmo tempo (1 = um por vez)": "how many scanners at the same time (1 = one at a time)",
    "reprova se algum scanner der erro ou estourar o tempo": "fail if any scanner errors or times out",
    "salva relatório em JSON": "save a JSON report",
    "salva relatório em Markdown": "save a Markdown report",
    "salva relatório em HTML (gráfico, filtros e busca)": "save an HTML report (chart, filters and search)",
    "salva no formato SARIF (VS Code / aba Security do GitHub)": "save in SARIF format (VS Code / GitHub Security tab)",
    "cria o workflow do GitHub Actions (.github/workflows/security-gate.yml)":
        "create the GitHub Actions workflow (.github/workflows/security-gate.yml)",
    "gera texto pronto pra IA corrigir (sem arquivo = mostra na tela)":
        "write a ready-to-paste text for an AI to fix (no file = print it)",
    "mostra só o resultado final": "show only the final result",
    "não junta o mesmo problema apontado por scanners diferentes":
        "don't merge the same issue reported by different scanners",
    "analisa também os arquivos que o .gitignore ignora": "also scan files ignored by .gitignore",
    "trata examples/, samples/, demo/ e tutorial/ como código de produção (por padrão os achados "
    "ali só avisam)":
        "treat examples/, samples/, demo/ and tutorial/ as production code (by default findings "
        "there only warn)",
    "arquivo de configuração (padrão: <projeto>/{nome})": "config file (default: <project>/{nome})",
    "não ler o {nome}": "don't read {nome}",
    "cria um {nome} de exemplo na pasta do projeto": "create an example {nome} in the project folder",
    "testa o Supabase de verdade com a chave anon: quais tabelas e buckets um visitante consegue ler (só leitura)":
        "test the real Supabase project with the anon key: which tables and buckets a visitor can read (read-only)",
    "URL do projeto (padrão: SUPABASE_URL do ambiente ou do .env)":
        "project URL (default: SUPABASE_URL from the environment or .env)",
    "chave anon/publishable (padrão: SUPABASE_ANON_KEY do ambiente ou do .env)":
        "anon/publishable key (default: SUPABASE_ANON_KEY from the environment or .env)",
    "o semgrep não roda as regras de fluxo de dado do gate": "semgrep doesn't run the gate's data-flow rules",
    "salva as regras de fluxo de dado num .yaml (para usar no semgrep direto)":
        "save the data-flow rules to a .yaml (to use with semgrep directly)",
    "lista as regras próprias (scanner custom)": "list the built-in rules (custom scanner)",
    "testa a lógica do gate sem precisar dos scanners": "test the gate's logic without the scanners",
    # --- mensagens dos achados (montadas com valores) ------------------------ #
    " [arquivo de teste: era {sev}]": " [test file: was {sev}]",
    " [exceção vencida em {data}]": " [exception expired on {data}]",
    " [exceção com data inválida: {data}]": " [exception with invalid date: {data}]",
    " [código de exemplo: era {sev}]": " [example code: was {sev}]",
    "{pacote} {versao}: {vid} — dependência vulnerável": "{pacote} {versao}: {vid} — vulnerable dependency",
    " (corrigido em {versoes})": " (fixed in {versoes})",
    "Atualize {pacote} para {versao}.": "Upgrade {pacote} to {versao}.",
    "Atualize {pacote} para {versao} ou mais nova.": "Upgrade {pacote} to {versao} or newer.",
    "Atualize {pacote} para uma versão corrigida.": "Upgrade {pacote} to a fixed version.",
    " Ela vem de outro pacote: atualize o pacote principal ou fixe {pacote}>={versao} no {arquivo}.":
        " It comes from another package: upgrade the parent package or pin {pacote}>={versao} in {arquivo}.",
    "segredo exposto: {regra}": "exposed secret: {regra}",
    "Revogue o segredo no serviço de origem e mova para o .env.":
        "Revoke the secret at the service that issued it and move it to .env.",
    "Script de CDN sem integrity (SRI): {url} (se o CDN for invadido, o script falso roda no seu site)":
        "CDN script without integrity (SRI): {url} (if the CDN is hacked, the fake script runs on your site)",
    "Imagem base sem versão fixa ({imagem}): cada build pode trazer uma imagem diferente":
        "Base image without a pinned version ({imagem}): each build may pull a different image",
    "Segredo fixo no Dockerfile ({instr} {nome}): fica gravado na imagem e qualquer um com a imagem lê":
        "Hardcoded secret in the Dockerfile ({instr} {nome}): it is baked into the image and anyone with the image can read it",
    "Senha/segredo fixo no docker-compose ({nome})": "Hardcoded password/secret in docker-compose ({nome})",
    "Action de terceiro presa por etiqueta, não por commit ({acao}): se a conta do autor for "
    "invadida, a etiqueta passa a apontar para código malicioso":
        "Third-party action pinned by tag, not by commit ({acao}): if the author's account is hacked, "
        "the tag can be moved to malicious code",
    "Tabela '{tabela}' sem RLS: com a chave anon, qualquer pessoa lê e altera os dados dela":
        "Table '{tabela}' without RLS: with the anon key, anyone can read and change its data",
    "Logo depois do create table: alter table {tabela} enable row level security; e crie policies "
    "só para o que cada usuário pode ver. (Se você já ligou o RLS pelo painel, marque: -- gate: ignore SG023)":
        "Right after create table: alter table {tabela} enable row level security; and create policies "
        "only for what each user may see. (If you already enabled RLS in the dashboard, mark it: -- gate: ignore SG023)",
    "RLS desligado na tabela '{tabela}' (fica aberta para a chave anon)":
        "RLS disabled on table '{tabela}' (it is open to the anon key)",
    "Policy em '{tabela}' deixa QUALQUER visitante gravar/alterar ({comando}) — using/with check (true)":
        "Policy on '{tabela}' lets ANY visitor write/change data ({comando}) — using/with check (true)",
    "Policy em '{tabela}' deixa qualquer visitante ler TODAS as linhas (using (true))":
        "Policy on '{tabela}' lets any visitor read ALL rows (using (true))",
    "Policy em '{tabela}' deixa qualquer usuário logado alterar ({comando}) os dados de TODOS":
        "Policy on '{tabela}' lets any logged-in user change ({comando}) EVERYONE's data",
    "{n} rota(s) POST/PUT/DELETE usam login por sessão (cookie) e não há proteção CSRF: outro site "
    "pode fazer o navegador do usuário logado enviar ações":
        "{n} POST/PUT/DELETE route(s) use session (cookie) login and there is no CSRF protection: another "
        "site can make the logged-in user's browser send actions",
    "Rota de login '{rota}' sem limite de tentativas (permite testar senhas sem parar)":
        "Login route '{rota}' without an attempt limit (allows guessing passwords nonstop)",
    "Qualquer visitante (chave anon) lê a tabela '{tabela}': {total} linha(s) visíveis, colunas: {colunas}":
        "Any visitor (anon key) can read table '{tabela}': {total} visible row(s), columns: {colunas}",
    ". Inclui dados sensíveis: {colunas}": ". Includes sensitive data: {colunas}",
    "Ligue o RLS (alter table {tabela} enable row level security) e crie policies só para quem pode "
    "ler (ex: using (auth.uid() = user_id)). Se a tabela é pública de propósito, ponha em [supabase] "
    "public_tables no security_gate.toml.":
        "Enable RLS (alter table {tabela} enable row level security) and create policies only for who may "
        "read (e.g. using (auth.uid() = user_id)). If the table is public on purpose, add it to [supabase] "
        "public_tables in security_gate.toml.",
    "Qualquer visitante (chave anon) lista os arquivos do bucket '{bucket}'":
        "Any visitor (anon key) can list the files in bucket '{bucket}'",
    "Restrinja a policy de select em storage.objects (ex: só o dono: (storage.foldername(name))[1] = "
    "auth.uid()::text). Se o bucket é público de propósito, ponha em [supabase] public_buckets no "
    "security_gate.toml.":
        "Restrict the select policy on storage.objects (e.g. owner only: (storage.foldername(name))[1] = "
        "auth.uid()::text). If the bucket is public on purpose, add it to [supabase] public_buckets in "
        "security_gate.toml.",
    # --- mensagens fixas dos achados ----------------------------------------- #
    ".env existe mas não está no .gitignore (senhas podem ir pro GitHub)":
        ".env exists but is not in .gitignore (passwords can end up on GitHub)",
    "Adicione a linha .env no arquivo .gitignore.": "Add a .env line to the .gitignore file.",
    "pip install flask-wtf e: from flask_wtf.csrf import CSRFProtect; CSRFProtect(app) "
    "(e {{ csrf_token() }} nos formulários). Mínimo: app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'.":
        "pip install flask-wtf and: from flask_wtf.csrf import CSRFProtect; CSRFProtect(app) "
        "(and {{ csrf_token() }} in forms). At least: app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'.",
    "App Flask sem cabeçalhos de segurança (Content-Security-Policy, X-Frame-Options): fica mais "
    "exposto a XSS e a ser embutido em sites falsos":
        "Flask app without security headers (Content-Security-Policy, X-Frame-Options): more exposed "
        "to XSS and to being embedded in fake sites",
    "Use flask-talisman (Talisman(app)) ou um @app.after_request que defina X-Frame-Options: DENY "
    "e Content-Security-Policy.":
        "Use flask-talisman (Talisman(app)) or an @app.after_request that sets X-Frame-Options: DENY "
        "and Content-Security-Policy.",
    "pip install flask-limiter e: limiter = Limiter(get_remote_address, app=app); "
    "@limiter.limit('5 per minute') na rota de login.":
        "pip install flask-limiter and: limiter = Limiter(get_remote_address, app=app); "
        "@limiter.limit('5 per minute') on the login route.",
    "Container roda como root (falta USER no Dockerfile): uma falha no app vira controle total do container":
        "Container runs as root (no USER in the Dockerfile): a bug in the app becomes full control of the container",
    "Crie um usuário e troque: RUN useradd -m app  e depois  USER app.":
        "Create a user and switch to it: RUN useradd -m app  and then  USER app.",
    "pull_request_target + checkout do código da PR: o código de qualquer pessoa roda com os "
    "segredos e permissão de escrita do repositório":
        "pull_request_target + checkout of the PR code: anyone's code runs with the repository's "
        "secrets and write permission",
    "Use o evento pull_request (sem segredos) ou não faça checkout do código da PR nesse workflow.":
        "Use the pull_request event (no secrets) or don't check out the PR code in this workflow.",
    "Remova o 'disable row level security' e crie policies para o acesso necessário.":
        "Remove the 'disable row level security' and create policies for the access you need.",
    "Função SECURITY DEFINER sem search_path fixo (roda com poder de dono e pode ser enganada "
    "por objetos de outro schema)":
        "SECURITY DEFINER function without a fixed search_path (runs with owner rights and can be "
        "tricked by objects in another schema)",
    "Acrescente na função: set search_path = '' (e use nomes completos, ex. public.tabela).":
        "Add to the function: set search_path = '' (and use full names, e.g. public.table).",
    "Bucket do Storage criado como público (qualquer pessoa com o link baixa os arquivos)":
        "Storage bucket created as public (anyone with the link can download the files)",
    "Use public = false e gere links temporários (createSignedUrl). Público só para arquivos "
    "feitos para todos verem.":
        "Use public = false and generate temporary links (createSignedUrl). Public only for files "
        "meant for everyone to see.",
    "Fixe a versão na URL e adicione integrity=\"sha384-...\" crossorigin=\"anonymous\" (o hash está "
    "no site do CDN, ex.: srihash.org), ou sirva o arquivo do seu próprio servidor.":
        "Pin the version in the URL and add integrity=\"sha384-...\" crossorigin=\"anonymous\" (the hash "
        "is on the CDN's site, e.g. srihash.org), or serve the file from your own server.",
    "Container com acesso ao computador hospedeiro (privileged, docker.sock, rede/pid do host ou "
    "SYS_ADMIN): fugir do container fica fácil":
        "Container with access to the host machine (privileged, docker.sock, host network/pid or "
        "SYS_ADMIN): escaping the container becomes easy",
    "Tire essa opção; se precisar de uma permissão, dê só a capability específica "
    "(cap_add: [NET_BIND_SERVICE]).":
        "Remove this option; if you need a permission, grant only the specific capability "
        "(cap_add: [NET_BIND_SERVICE]).",
    "Use variável: SENHA: ${SENHA} e deixe o valor no .env (fora do git).":
        "Use a variable: PASSWORD: ${PASSWORD} and keep the value in .env (out of git).",
    "Texto que vem de PR/issue (título, corpo, branch) dentro de run: (injeção de comando no GitHub Actions)":
        "Text from a PR/issue (title, body, branch) inside run: (command injection in GitHub Actions)",
    "Passe por variável de ambiente: env: TITULO: ${{ github.event.issue.title }} e use \"$TITULO\" no script.":
        "Pass it through an environment variable: env: TITLE: ${{ github.event.issue.title }} and use \"$TITLE\" in the script.",
    "Use o hash do commit: uses: dono/action@<sha de 40 letras>  # v1.2.3 (o Dependabot atualiza).":
        "Use the commit hash: uses: owner/action@<40-character sha>  # v1.2.3 (Dependabot keeps it updated).",
    "Workflow com permissions: write-all (o token pode alterar tudo no repositório)":
        "Workflow with permissions: write-all (the token can change everything in the repository)",
    "Dê só o necessário: permissions: { contents: read } e libere o resto por job.":
        "Grant only what's needed: permissions: { contents: read } and allow the rest per job.",
    "Baixa um script da internet e executa direto (curl | sh)":
        "Downloads a script from the internet and runs it directly (curl | sh)",
    "Baixe o arquivo, confira o hash (sha256sum -c) e só depois execute.":
        "Download the file, check its hash (sha256sum -c) and only then run it.",
    "Baixe o arquivo, confira o hash (sha256sum -c) e só depois execute; ou use o pacote oficial "
    "da distribuição.":
        "Download the file, check its hash (sha256sum -c) and only then run it; or use the distro's "
        "official package.",
    "Passe na hora de rodar (docker run -e / secrets do serviço) ou no build com RUN --mount=type=secret.":
        "Pass it at run time (docker run -e / the platform's secrets) or at build time with RUN --mount=type=secret.",
    "Fixe a versão: FROM python:3.12-slim (ou pelo digest @sha256:...).":
        "Pin the version: FROM python:3.12-slim (or by digest @sha256:...).",
    "GRANT de escrita para anon/public (só é seguro com RLS ligado e policies restritas)":
        "Write GRANT to anon/public (only safe with RLS on and strict policies)",
    "Dê só o necessário (ex.: grant select ... to anon) e confira o RLS da tabela.":
        "Grant only what's needed (e.g. grant select ... to anon) and check the table's RLS.",
    "Rota de admin sem decorator de login aparente": "Admin route without an obvious login decorator",
    "Proteja com @login_required (ou seu decorator de admin) logo abaixo do @app.route.":
        "Protect it with @login_required (or your admin decorator) right below @app.route.",
    "Troque (true) por uma condição, por exemplo: using (auth.uid() = user_id) e use 'to authenticated'.":
        "Replace (true) with a condition, for example: using (auth.uid() = user_id) and use 'to authenticated'.",
    "Se a tabela não é pública de propósito, use: to authenticated using (auth.uid() = user_id).":
        "If the table is not public on purpose, use: to authenticated using (auth.uid() = user_id).",
    "Limite ao dono da linha: using (auth.uid() = user_id) with check (auth.uid() = user_id).":
        "Limit it to the row's owner: using (auth.uid() = user_id) with check (auth.uid() = user_id).",
    "Recebe postMessage sem conferir de qual site veio (qualquer site que abrir sua página pode mandar comandos)":
        "Receives postMessage without checking which site sent it (any site that opens your page can send commands)",
    "No começo do ouvinte: if (event.origin !== 'https://site-confiavel.com') return;":
        "At the start of the listener: if (event.origin !== 'https://trusted-site.com') return;",
    "Chave service_role do Supabase dentro do front-end (dá acesso TOTAL ao banco pra qualquer visitante)":
        "Supabase service_role key in the front-end (gives ANY visitor FULL access to the database)",
    "Revogue/rotacione a chave no painel do Supabase. No front-end use só a chave anon com RLS ligado.":
        "Revoke/rotate the key in the Supabase dashboard. In the front-end use only the anon key with RLS on.",
    # --- regras de linha (LINE_RULES) ---------------------------------------- #
    "Flask com debug=True (expõe console que executa código no servidor)":
        "Flask with debug=True (exposes a console that runs code on the server)",
    "Use debug=os.getenv('FLASK_DEBUG') == '1' e nunca ligue debug em produção.":
        "Use debug=os.getenv('FLASK_DEBUG') == '1' and never turn debug on in production.",
    "SECRET_KEY fixa no código (permite forjar sessões/cookies)":
        "Hardcoded SECRET_KEY in the code (allows forging sessions/cookies)",
    "Leia de variável de ambiente: app.secret_key = os.environ['SECRET_KEY'].":
        "Read it from an environment variable: app.secret_key = os.environ['SECRET_KEY'].",
    "Chave do Supabase escrita direto no código Python": "Supabase key written directly in Python code",
    "Mova SUPABASE_URL e SUPABASE_KEY para o .env e use os.getenv().":
        "Move SUPABASE_URL and SUPABASE_KEY to .env and use os.getenv().",
    "SQL montado com f-string/concatenação (risco de SQL injection)":
        "SQL built with an f-string/concatenation (SQL injection risk)",
    "Use parâmetros: cursor.execute('... WHERE id = ?', (valor,)).":
        "Use parameters: cursor.execute('... WHERE id = ?', (value,)).",
    "render_template_string com texto montado (risco de SSTI: execução de código)":
        "render_template_string with built text (SSTI risk: code execution)",
    "Use render_template() com arquivo .html e passe dados como variáveis.":
        "Use render_template() with an .html file and pass data as variables.",
    "Uso de render_template_string (confira se não recebe dado do usuário)":
        "Use of render_template_string (check that it doesn't receive user data)",
    "Prefira render_template() com arquivo .html.": "Prefer render_template() with an .html file.",
    "CORS aberto para qualquer site": "CORS open to any site",
    "Restrinja: CORS(app, origins=['https://seu-dominio.com']).":
        "Restrict it: CORS(app, origins=['https://your-domain.com']).",
    "Cookie de sessão sem proteção (SECURE/HTTPONLY = False)":
        "Session cookie without protection (SECURE/HTTPONLY = False)",
    "Em produção use SESSION_COOKIE_SECURE = True e SESSION_COOKIE_HTTPONLY = True.":
        "In production use SESSION_COOKIE_SECURE = True and SESSION_COOKIE_HTTPONLY = True.",
    "Verificação de certificado SSL desligada (verify=False)":
        "SSL certificate verification turned off (verify=False)",
    "Remova verify=False; se for certificado próprio, aponte verify='caminho/ca.pem'.":
        "Remove verify=False; for a self-signed certificate, point to verify='path/ca.pem'.",
    "Filtro |safe no template (desliga a proteção contra XSS)":
        "|safe filter in the template (turns off XSS protection)",
    "Só use |safe em conteúdo que você mesmo gerou, nunca em texto do usuário.":
        "Only use |safe on content you generated yourself, never on user text.",
    "Chave de API (OpenAI/Gemini/Anthropic/Stripe) escrita no código":
        "API key (OpenAI/Gemini/Anthropic/Stripe) written in the code",
    "Revogue essa chave no painel do serviço, gere outra e guarde só no .env.":
        "Revoke this key in the service's dashboard, create a new one and keep it only in .env.",
    "Menção a service_role no front-end (essa chave nunca pode ir pro navegador)":
        "service_role mentioned in the front-end (this key must never reach the browser)",
    "No front-end use só a chave anon + RLS ligado; service_role fica no back-end.":
        "In the front-end use only the anon key + RLS on; service_role stays in the back-end.",
    "Comando do sistema montado com texto (risco de command injection)":
        "System command built from text (command injection risk)",
    "Use subprocess.run(['programa', arg1, arg2]) com lista e sem shell=True.":
        "Use subprocess.run(['program', arg1, arg2]) with a list and without shell=True.",
    "eval/exec com dado do usuário (executa qualquer código no servidor)":
        "eval/exec with user data (runs any code on the server)",
    "Nunca use eval/exec em dado externo; para números/listas use json.loads ou ast.literal_eval.":
        "Never use eval/exec on external data; for numbers/lists use json.loads or ast.literal_eval.",
    "Desserialização insegura (pickle/yaml.load podem executar código)":
        "Unsafe deserialization (pickle/yaml.load can run code)",
    "Use json para dados externos; para YAML use yaml.safe_load().":
        "Use json for external data; for YAML use yaml.safe_load().",
    "Verificação do JWT desligada (qualquer um forja um token válido)":
        "JWT verification turned off (anyone can forge a valid token)",
    "Valide sempre: jwt.decode(token, CHAVE, algorithms=['HS256']).":
        "Always verify: jwt.decode(token, KEY, algorithms=['HS256']).",
    "Redirect para endereço vindo do usuário (open redirect, usado em phishing)":
        "Redirect to an address from the user (open redirect, used in phishing)",
    "Só redirecione para caminhos internos: confira que começa com '/' e não com '//', ou use url_for().":
        "Only redirect to internal paths: check that it starts with '/' and not '//', or use url_for().",
    "Caminho de arquivo vindo do usuário (path traversal: lê qualquer arquivo do servidor)":
        "File path from the user (path traversal: reads any file on the server)",
    "Use send_from_directory(PASTA, secure_filename(nome)) ou uma lista de arquivos permitidos.":
        "Use send_from_directory(FOLDER, secure_filename(name)) or a list of allowed files.",
    "Use public: false e gere links temporários com createSignedUrl(). Público só para arquivos "
    "feitos para todos verem (logo, fotos de produto).":
        "Use public: false and generate temporary links with createSignedUrl(). Public only for files "
        "meant for everyone to see (logo, product photos).",
    "Chave secreta numa variável pública (NEXT_PUBLIC_/VITE_/REACT_APP_...): o build coloca o valor "
    "no JavaScript que vai pro navegador":
        "Secret key in a public variable (NEXT_PUBLIC_/VITE_/REACT_APP_...): the build puts the value "
        "in the JavaScript sent to the browser",
    "Tire o prefixo público: o segredo só pode ser lido no servidor (API route, server action, "
    "Edge Function). No navegador use só a chave anon.":
        "Remove the public prefix: the secret may only be read on the server (API route, server action, "
        "Edge Function). In the browser use only the anon key.",
    "HTML montado com dado dinâmico e inserido na página sem limpar (risco de XSS)":
        "HTML built with dynamic data and inserted into the page without sanitizing (XSS risk)",
    "Mostre texto com textContent / {variavel} (o React e o Vue já escapam). Se precisar mesmo de "
    "HTML, limpe antes: DOMPurify.sanitize(html).":
        "Show text with textContent / {variable} (React and Vue already escape it). If you really need "
        "HTML, sanitize it first: DOMPurify.sanitize(html).",
    "eval / new Function / setTimeout com texto no front-end (executa código montado como texto; "
    "se tiver dado do usuário, vira XSS)":
        "eval / new Function / setTimeout with text in the front-end (runs code built as text; "
        "with user data it becomes XSS)",
    "Para dados use JSON.parse(); no setTimeout passe uma função: setTimeout(() => fazer(), 1000).":
        "For data use JSON.parse(); in setTimeout pass a function: setTimeout(() => doIt(), 1000).",
    "Token/senha guardado no localStorage (qualquer XSS na página consegue ler e roubar a sessão)":
        "Token/password stored in localStorage (any XSS on the page can read it and steal the session)",
    "Prefira cookie HttpOnly + Secure + SameSite feito pelo servidor. Se usar o cliente do Supabase, "
    "deixe ele cuidar da sessão e nunca guarde senha.":
        "Prefer an HttpOnly + Secure + SameSite cookie set by the server. If you use the Supabase client, "
        "let it handle the session and never store passwords.",
    "Filtro $where do Mongo montado com texto (NoSQL injection: o dado vira código executado no banco)":
        "Mongo $where filter built from text (NoSQL injection: the data becomes code run in the database)",
    "Não use $where: troque por operadores normais ({ userId: id, stocks: { $gt: n } }) com valores "
    "convertidos (Number(x)).":
        "Don't use $where: switch to regular operators ({ userId: id, stocks: { $gt: n } }) with "
        "converted values (Number(x)).",
    "Escape automático do template desligado (autoescape) — todo dado mostrado na página vira risco de XSS":
        "Template auto-escaping turned off (autoescape) — every value shown on the page becomes an XSS risk",
    "Deixe o autoescape ligado (é o padrão) e marque como seguro só o HTML que você mesmo gerou.":
        "Keep autoescape on (it's the default) and mark as safe only HTML you generated yourself.",
    "Segredo de sessão/cookie/JWT fixo no código JavaScript (permite forjar sessões e tokens)":
        "Session/cookie/JWT secret hardcoded in JavaScript (lets anyone forge sessions and tokens)",
    "Leia de variável de ambiente: secret: process.env.SESSION_SECRET (e troque o valor que já foi "
    "publicado).":
        "Read it from an environment variable: secret: process.env.SESSION_SECRET (and rotate the value "
        "that was already published).",
    "postMessage com destino '*' (qualquer site que abrir ou embutir sua página recebe a mensagem)":
        "postMessage with target '*' (any site that opens or embeds your page receives the message)",
    "Diga o site de destino: janela.postMessage(dados, 'https://seu-dominio.com').":
        "Name the target site: win.postMessage(data, 'https://your-domain.com').",
    "Redireciona para endereço que veio da URL (?next=, ?redirect=): open redirect, usado em phishing":
        "Redirects to an address taken from the URL (?next=, ?redirect=): open redirect, used in phishing",
    "Só aceite caminhos internos: confira que começa com '/' e não com '//' (ou compare com uma "
    "lista de destinos permitidos).":
        "Only accept internal paths: check that it starts with '/' and not '//' (or compare against a "
        "list of allowed destinations).",
    "Requisição sem criptografia (http:// ou ws://) a partir do front-end":
        "Unencrypted request (http:// or ws://) from the front-end",
    "Use https:// e wss://. O navegador bloqueia http:// em página https, e na rede o conteúdo pode "
    "ser lido ou trocado.":
        "Use https:// and wss://. Browsers block http:// on https pages, and on the network the content "
        "can be read or changed.",
    "Source maps públicos no build de produção (qualquer um vê o código-fonte original do front-end)":
        "Public source maps in the production build (anyone can see the original front-end source code)",
    "Desligue (false) ou use sourcemap: 'hidden' e mande os .map só para o serviço de erros (Sentry etc.).":
        "Turn them off (false) or use sourcemap: 'hidden' and send the .map files only to the error service (Sentry etc.).",
    "Upload salvo com o nome enviado pelo usuário (sem secure_filename)":
        "Upload saved with the name sent by the user (no secure_filename)",
    "from werkzeug.utils import secure_filename; arquivo.save(os.path.join(PASTA, "
    "secure_filename(arquivo.filename))).":
        "from werkzeug.utils import secure_filename; file.save(os.path.join(FOLDER, "
        "secure_filename(file.filename))).",
    # --- descrição das regras (--list-rules / SARIF) ------------------------- #
    "Chave service_role do Supabase dentro do front-end": "Supabase service_role key in the front-end",
    ".env existe mas não está no .gitignore": ".env exists but is not in .gitignore",
    "Tabela do Supabase sem RLS (row level security) ligado": "Supabase table without RLS (row level security) enabled",
    "RLS desligado numa tabela (disable row level security)": "RLS turned off on a table (disable row level security)",
    "Policy do RLS aberta para todos (using (true))": "RLS policy open to everyone (using (true))",
    "Função SECURITY DEFINER sem search_path fixo": "SECURITY DEFINER function without a fixed search_path",
    "GRANT de escrita para anon/public": "Write GRANT to anon/public",
    "Rotas POST com login por sessão e sem proteção CSRF": "POST routes with session login and no CSRF protection",
    "Rota de login sem limite de tentativas": "Login route without an attempt limit",
    "App Flask sem cabeçalhos de segurança (CSP / X-Frame-Options)":
        "Flask app without security headers (CSP / X-Frame-Options)",
    "Recebe postMessage sem conferir de qual site veio (event.origin)":
        "Receives postMessage without checking the sender (event.origin)",
    "Script de CDN sem integrity (SRI)": "CDN script without integrity (SRI)",
    "Container roda como root (Dockerfile sem USER)": "Container runs as root (Dockerfile without USER)",
    "Segredo fixo no Dockerfile (ENV/ARG) ou no docker-compose":
        "Hardcoded secret in the Dockerfile (ENV/ARG) or docker-compose",
    "Baixa script da internet e executa direto (curl | sh)":
        "Downloads a script from the internet and runs it directly (curl | sh)",
    "Imagem base do Dockerfile sem versão fixa (:latest)": "Dockerfile base image without a pinned version (:latest)",
    "Container com acesso ao hospedeiro (privileged, docker.sock, host)":
        "Container with access to the host (privileged, docker.sock, host)",
    "GitHub Actions: pull_request_target com checkout do código da PR":
        "GitHub Actions: pull_request_target with checkout of the PR code",
    "GitHub Actions: texto de PR/issue dentro de run: (injeção de comando)":
        "GitHub Actions: PR/issue text inside run: (command injection)",
    "GitHub Actions: action de terceiro sem hash de commit": "GitHub Actions: third-party action without a commit hash",
    "GitHub Actions: permissions: write-all": "GitHub Actions: permissions: write-all",
    "Supabase ao vivo: visitante (chave anon) lê a tabela (CRITICAL se tem dado sensível)":
        "Supabase live: a visitor (anon key) can read the table (CRITICAL with sensitive data)",
    "Supabase ao vivo: visitante (chave anon) lista os arquivos do bucket":
        "Supabase live: a visitor (anon key) can list the bucket's files",
    # --- regras de fluxo de dado (semgrep) ----------------------------------- #
    "SQL injection: dado da requisição chega na consulta SQL montada como texto.":
        "SQL injection: request data reaches an SQL query built as text.",
    "Use parâmetros: cursor.execute(\"... WHERE id = %s\", (valor,)) ou o ORM.":
        "Use parameters: cursor.execute(\"... WHERE id = %s\", (value,)) or the ORM.",
    "Injeção de comando (command injection): dado da requisição chega no shell.":
        "Command injection: request data reaches the shell.",
    "Passe uma lista sem shell: subprocess.run([\"prog\", valor]); nunca shell=True com dado do usuário.":
        "Pass a list without a shell: subprocess.run([\"prog\", value]); never shell=True with user data.",
    "Template injection (SSTI): dado da requisição vira o próprio template.":
        "Template injection (SSTI): request data becomes the template itself.",
    "Use render_template(\"arquivo.html\", valor=valor): o dado vai como variável, não como template.":
        "Use render_template(\"file.html\", value=value): the data goes in as a variable, not as the template.",
    "Path traversal: dado da requisição decide o caminho do arquivo aberto (../../etc/passwd).":
        "Path traversal: request data decides the path of the opened file (../../etc/passwd).",
    "Use send_from_directory(PASTA, nome) ou secure_filename(nome) antes de montar o caminho.":
        "Use send_from_directory(FOLDER, name) or secure_filename(name) before building the path.",
    "SSRF: dado da requisição decide a URL que o servidor acessa.":
        "SSRF: request data decides the URL the server fetches.",
    "Não aceite a URL inteira do usuário: use uma lista de domínios permitidos e bloqueie IPs internos.":
        "Don't accept the whole URL from the user: use an allow-list of domains and block internal IPs.",
    "Open redirect: dado da requisição decide para onde o usuário é redirecionado.":
        "Open redirect: request data decides where the user is redirected.",
    "Redirecione só para rotas internas (url_for) ou confira o destino numa lista permitida.":
        "Only redirect to internal routes (url_for) or check the destination against an allow-list.",
    "Execução de código (eval/exec): dado da requisição é executado como Python.":
        "Code execution (eval/exec): request data is run as Python.",
    "Nunca rode eval/exec com dado do usuário; para números use int()/float(), para dados ast.literal_eval.":
        "Never run eval/exec on user data; for numbers use int()/float(), for data ast.literal_eval.",
    "Desserialização insegura: dado da requisição chega em pickle/yaml.load.":
        "Unsafe deserialization: request data reaches pickle/yaml.load.",
    "Use json.loads, ou yaml.safe_load; pickle só com dado que você mesmo gerou.":
        "Use json.loads or yaml.safe_load; pickle only with data you generated yourself.",
    "Use parâmetros: db.query(\"... WHERE id = $1\", [valor]) ou o query builder do ORM.":
        "Use parameters: db.query(\"... WHERE id = $1\", [value]) or the ORM's query builder.",
    "Use execFile/spawn com lista de argumentos (sem shell); nunca exec() com dado do usuário.":
        "Use execFile/spawn with an argument list (no shell); never exec() with user data.",
    "Path traversal: dado da requisição decide o caminho do arquivo (../../etc/passwd).":
        "Path traversal: request data decides the file path (../../etc/passwd).",
    "Use path.basename(nome) e confira que o caminho final fica dentro da pasta permitida.":
        "Use path.basename(name) and check that the final path stays inside the allowed folder.",
    "Redirecione só para caminhos internos (começando com /, sem //) ou para uma lista permitida.":
        "Only redirect to internal paths (starting with /, not //) or to an allow-list.",
    "Execução de código (eval): dado da requisição é executado como JavaScript.":
        "Code execution (eval): request data is run as JavaScript.",
    "Nunca use eval/new Function/vm com dado do usuário; para dados use JSON.parse.":
        "Never use eval/new Function/vm with user data; for data use JSON.parse.",
    "XSS refletido: dado da requisição volta na resposta HTML sem escapar.":
        "Reflected XSS: request data comes back in the HTML response without escaping.",
    "Responda com res.json(...) ou escape o texto (escape-html) antes de res.send.":
        "Respond with res.json(...) or escape the text (escape-html) before res.send.",
    "NoSQL injection: dado da requisição vai direto no filtro do Mongo ({\"$ne\": null} passa o login).":
        "NoSQL injection: request data goes straight into the Mongo filter ({\"$ne\": null} bypasses the login).",
    "Converta para texto antes (String(valor)) ou use express-mongo-sanitize.":
        "Convert it to text first (String(value)) or use express-mongo-sanitize.",
    "Injeção no filtro do Supabase: dado da requisição montado no texto do .or()/.filter().":
        "Supabase filter injection: request data is built into the text of .or()/.filter().",
    "Use os filtros separados (.eq(\"coluna\", valor)) em vez de montar o texto do .or().":
        "Use separate filters (.eq(\"column\", value)) instead of building the .or() text.",
}


# =========================================================================== #
# CLI
# =========================================================================== #
def _cfg_get(cfg: dict, key: str, default=None):
    return (cfg.get("gate") or {}).get(key, default)


def _lang_da_linha_de_comando(argv: list[str]) -> str:
    """--lang en / --lang=en (lido antes do argparse, para a ajuda já sair traduzida)."""
    for i, a in enumerate(argv):
        if a == "--lang" and i + 1 < len(argv):
            return argv[i + 1].lower()
        if a.startswith("--lang="):
            return a.split("=", 1)[1].lower()
    return ""


def main() -> int:
    global _QUIET
    lang_cli = _lang_da_linha_de_comando(sys.argv[1:])
    lang_env = os.environ.get("SECURITY_GATE_LANG", "").lower()
    set_lang(lang_cli or lang_env or "pt")
    arq, sev, pasta = T("ARQUIVO"), "SEV", T("PASTA")
    parser = argparse.ArgumentParser(
        description=T("Security Gate v{versao} — roda scanners de segurança e decide PASSOU/REPROVOU.",
                      versao=__version__)
    )
    parser.add_argument("path", nargs="?", default=".",
                        help=T("pasta do projeto a escanear (padrão: pasta atual)"))
    parser.add_argument("--lang", choices=LANGS, default=None,
                        help=T("idioma das mensagens: pt (padrão) ou en. Também: "
                               "SECURITY_GATE_LANG ou lang no security_gate.toml"))
    parser.add_argument("--fail-on", nargs="+", default=None, metavar=sev,
                        help=T("severidades que REPROVAM (padrão: HIGH CRITICAL)"))
    parser.add_argument("--only", nargs="+", default=None, metavar="SCANNER",
                        help=T("rodar só esses scanners (ex: --only custom bandit)"))
    parser.add_argument("--exclude", nargs="*", default=None, metavar=pasta,
                        help=T("pastas a ignorar. Sozinho (sem nomes) usa a lista padrão: {lista}",
                               lista=", ".join(DEFAULT_EXCLUDES)))
    parser.add_argument("--ignore", nargs="+", default=None, metavar=T("REGRA"),
                        help=T("exceções: REGRA, REGRA:arquivo ou REGRA:arquivo:linha"))
    parser.add_argument("--changed", nargs="?", const="HEAD", default=None, metavar="REF",
                        help=T("analisa só arquivos alterados no git (padrão: desde o último "
                               "commit; ex: --changed main)"))
    parser.add_argument("--baseline", metavar=arq,
                        help=T("usa esse baseline (padrão: <projeto>/{nome} se existir)",
                               nome=BASELINE_NAME))
    parser.add_argument("--baseline-create", nargs="?", const="", default=None, metavar=arq,
                        help=T("registra os problemas atuais como 'já existentes'"))
    parser.add_argument("--no-baseline", action="store_true", help=T("ignora o baseline"))
    parser.add_argument("--timeout", type=int, default=None, metavar=T("SEG"),
                        help=T("tempo máximo por scanner (padrão: {s}s)", s=DEFAULT_TIMEOUT))
    parser.add_argument("--jobs", type=int, default=None, metavar="N",
                        help=T("quantos scanners ao mesmo tempo (1 = um por vez)"))
    parser.add_argument("--strict", action="store_true",
                        help=T("reprova se algum scanner der erro ou estourar o tempo"))
    parser.add_argument("--report-json", metavar=arq, help=T("salva relatório em JSON"))
    parser.add_argument("--report-md", metavar=arq, help=T("salva relatório em Markdown"))
    parser.add_argument("--report-html", metavar=arq,
                        help=T("salva relatório em HTML (gráfico, filtros e busca)"))
    parser.add_argument("--sarif", metavar=arq,
                        help=T("salva no formato SARIF (VS Code / aba Security do GitHub)"))
    parser.add_argument("--init-ci", action="store_true",
                        help=T("cria o workflow do GitHub Actions (.github/workflows/security-gate.yml)"))
    parser.add_argument("--ai-prompt", nargs="?", const="-", default=None, metavar=arq,
                        help=T("gera texto pronto pra IA corrigir (sem arquivo = mostra na tela)"))
    parser.add_argument("--quiet", action="store_true", help=T("mostra só o resultado final"))
    parser.add_argument("--no-group", action="store_true",
                        help=T("não junta o mesmo problema apontado por scanners diferentes"))
    parser.add_argument("--no-gitignore", action="store_true",
                        help=T("analisa também os arquivos que o .gitignore ignora"))
    parser.add_argument("--no-exclude-examples", action="store_true",
                        help=T("trata examples/, samples/, demo/ e tutorial/ como código de "
                               "produção (por padrão os achados ali só avisam)"))
    parser.add_argument("--config", metavar=arq,
                        help=T("arquivo de configuração (padrão: <projeto>/{nome})", nome=CONFIG_NAME))
    parser.add_argument("--no-config", action="store_true",
                        help=T("não ler o {nome}", nome=CONFIG_NAME))
    parser.add_argument("--init-config", action="store_true",
                        help=T("cria um {nome} de exemplo na pasta do projeto", nome=CONFIG_NAME))
    parser.add_argument("--supabase-live", action="store_true",
                        help=T("testa o Supabase de verdade com a chave anon: quais tabelas e buckets "
                               "um visitante consegue ler (só leitura)"))
    parser.add_argument("--supabase-url", metavar="URL",
                        help=T("URL do projeto (padrão: SUPABASE_URL do ambiente ou do .env)"))
    parser.add_argument("--supabase-key", metavar=T("CHAVE"),
                        help=T("chave anon/publishable (padrão: SUPABASE_ANON_KEY do ambiente ou do .env)"))
    parser.add_argument("--no-taint", action="store_true",
                        help=T("o semgrep não roda as regras de fluxo de dado do gate"))
    parser.add_argument("--no-exploit-intel", action="store_true",
                        help=T("não consulta CISA KEV nem EPSS para as dependências vulneráveis"))
    parser.add_argument("--epss-threshold", type=float, default=None, metavar="N",
                        help=T("EPSS (0 a 1) a partir do qual a dependência sobe para HIGH "
                               "(padrão: {p})", p=EPSS_LIMIAR_PADRAO))
    parser.add_argument("--export-semgrep-rules", metavar=arq,
                        help=T("salva as regras de fluxo de dado num .yaml (para usar no semgrep direto)"))
    parser.add_argument("--list-rules", action="store_true",
                        help=T("lista as regras próprias (scanner custom)"))
    parser.add_argument("--self-test", action="store_true",
                        help=T("testa a lógica do gate sem precisar dos scanners"))
    parser.add_argument("--version", action="version", version=f"security_gate {__version__}")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if args.list_rules:
        return list_rules()
    if args.export_semgrep_rules:
        save_text(args.export_semgrep_rules, semgrep_taint_yaml() + "\n")
        print(T("{n} regras salvas em {arquivo}  (uso: semgrep scan --config {arquivo} .)",
                n=len(TAINT_RULES), arquivo=args.export_semgrep_rules))
        return 0

    alvo = Path(args.path)
    if not alvo.exists():
        print(f"{C.RED}{T('erro:')}{C.END} " + T("caminho não existe: {caminho}", caminho=alvo))
        return 2

    if args.init_config:
        return init_config(str(alvo))
    if args.init_ci:
        return init_ci(str(alvo))

    # --- configuração: linha de comando > security_gate.toml > padrão ------ #
    cfg, cfg_path = ({}, "") if args.no_config else load_config(str(alvo), args.config)
    # idioma: --lang > SECURITY_GATE_LANG > lang no toml > português
    if not (args.lang or lang_env) and _cfg_get(cfg, "lang"):
        set_lang(str(_cfg_get(cfg, "lang")).lower())

    fail_on = args.fail_on or _cfg_get(cfg, "fail_on") or DEFAULT_FAIL_ON
    for s in fail_on:
        if str(s).upper() not in SEVERITY_ORDER:
            print(f"{C.RED}{T('erro:')}{C.END} " + T("severidade inválida '{sev}'. Use: {lista}",
                                          sev=s, lista=", ".join(SEVERITY_ORDER)))
            return 2
    fail_on = [str(s).upper() for s in fail_on]

    only = args.only or _cfg_get(cfg, "scanners") or None
    if only:  # aceita "--only semgrep bandit" e "--only semgrep,bandit"
        only = [s.strip() for item in only for s in str(item).split(",") if s.strip()]

    if args.exclude is not None:
        excludes = args.exclude if args.exclude else list(DEFAULT_EXCLUDES)
    else:
        ex_cfg = _cfg_get(cfg, "exclude", [])
        if ex_cfg is True:
            excludes = list(DEFAULT_EXCLUDES)
        elif isinstance(ex_cfg, list):
            excludes = [str(x) for x in ex_cfg]
        else:
            excludes = []

    ignore = list(_cfg_get(cfg, "ignore", []) or []) + list(args.ignore or [])

    report_json = args.report_json or _cfg_get(cfg, "report_json") or None
    report_md = args.report_md or _cfg_get(cfg, "report_md") or None
    report_html = args.report_html or _cfg_get(cfg, "report_html") or None
    sarif_out = args.sarif or _cfg_get(cfg, "sarif") or None
    ai_prompt = args.ai_prompt if args.ai_prompt is not None else (_cfg_get(cfg, "ai_prompt") or None)

    # "is not None" (e não "or"): assim um 0 digitado chega na validação e vira erro,
    # em vez de ser trocado em silêncio pelo valor padrão.
    timeout = args.timeout if args.timeout is not None else _cfg_get(cfg, "timeout", DEFAULT_TIMEOUT)
    jobs = args.jobs if args.jobs is not None else _cfg_get(cfg, "jobs")
    strict = args.strict or bool(_cfg_get(cfg, "strict", False))
    try:
        timeout = int(timeout)
        jobs = int(jobs) if jobs is not None else None
    except (TypeError, ValueError):
        print(f"{C.RED}{T('erro:')}{C.END} " + T("timeout/jobs precisam ser números."))
        return 2
    if timeout <= 0 or (jobs is not None and jobs <= 0):
        print(f"{C.RED}{T('erro:')}{C.END} " + T("timeout e jobs precisam ser maiores que zero."))
        return 2

    _QUIET = args.quiet or bool(_cfg_get(cfg, "quiet", False))

    _CUSTOM_DISABLED.clear()
    _CUSTOM_DISABLED.update(str(x) for x in ((cfg.get("custom") or {}).get("disable", []) or []))

    if cfg_path:
        log(f"{C.GRAY}[gate] {T('usando configuração: {arquivo}', arquivo=cfg_path)}{C.END}")

    taint = not args.no_taint and bool(_cfg_get(cfg, "semgrep_taint", True))
    exemplos = not args.no_exclude_examples and bool(_cfg_get(cfg, "exclude_examples", True))
    limiar = (args.epss_threshold if args.epss_threshold is not None
              else _cfg_get(cfg, "epss_threshold", EPSS_LIMIAR_PADRAO))
    try:
        limiar = float(limiar)
    except (TypeError, ValueError):
        limiar = -1.0
    if not 0 <= limiar <= 1:
        print(f"{C.RED}{T('erro:')}{C.END} " + T("epss_threshold precisa ser um número de 0 a 1."))
        return 2
    ctx = ScanContext(root=str(alvo), excludes=excludes, timeout=timeout, semgrep_taint=taint,
                      examples_low=exemplos, epss_threshold=limiar,
                      exploit_intel=(not args.no_exploit_intel
                                     and bool(_cfg_get(cfg, "exploit_intel", True))))

    # --- Supabase ao vivo (só quando pedido) -------------------------------- #
    if args.supabase_live:
        sb_cfg = cfg.get("supabase") or {}
        env_url, env_chave = supabase_env_do_projeto(str(alvo))
        ctx.supabase_url = (args.supabase_url or os.environ.get("SUPABASE_URL")
                            or sb_cfg.get("url") or env_url or "")
        ctx.supabase_key = (args.supabase_key or os.environ.get("SUPABASE_ANON_KEY")
                            or env_chave or "")
        ctx.supabase_public = {str(x) for x in (list(sb_cfg.get("public_tables") or [])
                                                + list(sb_cfg.get("public_buckets") or []))}
        SCANNERS["supabase-live"] = (None, run_supabase_live)
        if only and "supabase-live" not in only:
            only = [*only, "supabase-live"]
        if ctx.supabase_url:
            log(f"{C.GRAY}[gate] " + T("Supabase ao vivo: {url} (só leitura, chave anon)",
                                       url=ctx.supabase_url) + C.END)
    if not args.no_gitignore and bool(_cfg_get(cfg, "gitignore", True)):
        ctx.gitignored = git_ignored_paths(str(alvo))

    # --- modo --changed ------------------------------------------------------ #
    if args.changed is not None:
        if args.baseline_create is not None:
            print(f"{C.RED}{T('erro:')}{C.END} " + T("--baseline-create precisa analisar o projeto todo "
                                          "(não use junto com --changed)."))
            return 2
        try:
            ctx.changed = git_changed_files(str(alvo), args.changed, excludes)
        except GateError as e:
            print(f"{C.RED}{T('erro:')}{C.END} " + str(e))
            return 2
        if not ctx.changed:
            print(T("Nenhum arquivo mudou desde '{ref}'.", ref=args.changed)
                  + f" {T('RESULTADO:')} {C.GREEN}{C.BOLD}✔ {T('PASSOU')}{C.END} "
                  + T("(nada para analisar)."))
            return 0
        log(f"{C.GRAY}[gate] " + T("modo --changed: {n} arquivo(s) alterado(s) desde '{ref}'",
                                   n=len(ctx.changed), ref=args.changed) + C.END)

    # --- criar baseline ------------------------------------------------------ #
    if args.baseline_create is not None:
        destino = (args.baseline_create or _cfg_get(cfg, "baseline")
                   or str(alvo / BASELINE_NAME))
        # sem agrupar: o baseline guarda um item por scanner
        result = run_gate(ctx, fail_on, only, ignore, None, strict, jobs, group=False)
        save_baseline(destino, result.findings, LineCache(str(alvo)))
        print(f"\n{C.GREEN}{T('Baseline criado:')}{C.END} {destino}")
        print("  " + T("{n} problema(s) registrado(s) como 'já existentes'. "
                       "A partir de agora, só problemas NOVOS reprovam.", n=len(result.findings)))
        if result.skipped:
            print(f"{C.GRAY}  " + T("Atenção: scanners pulados não entraram no baseline: {lista}",
                                    lista=", ".join(result.skipped)) + C.END)
        return 0

    # --- carregar baseline --------------------------------------------------- #
    baseline = None
    baseline_path = ""
    if not args.no_baseline:
        explicito = args.baseline or _cfg_get(cfg, "baseline")
        candidato = Path(explicito) if explicito else alvo / BASELINE_NAME
        if not candidato.is_absolute() and explicito and not candidato.exists():
            candidato = alvo / explicito
        if candidato.exists():
            try:
                baseline = load_baseline(str(candidato))
                baseline_path = str(candidato)
                log(f"{C.GRAY}[gate] " + T("usando baseline: {arquivo} ({n} problema(s) antigo(s))",
                                           arquivo=candidato, n=sum(baseline.values())) + C.END)
            except Exception as e:  # noqa: BLE001
                print(f"{C.YELLOW}{T('aviso:')}{C.END} " + T("baseline inválido ({erro}); ignorando.", erro=e))
        elif explicito:
            print(f"{C.YELLOW}{T('aviso:')}{C.END} " + T("baseline não encontrado: {arquivo}", arquivo=candidato))

    agrupar = not args.no_group and bool(_cfg_get(cfg, "group", True))
    result = run_gate(ctx, fail_on, only, ignore, baseline, strict, jobs, group=agrupar)
    result.baseline_file = baseline_path
    if ctx.changed is not None:
        result.changed_info = T("só arquivos alterados desde '{ref}' ({n} arquivo(s))",
                                ref=args.changed, n=len(ctx.changed))
    print_report(result, fail_on)

    rerun = f'python security_gate.py "{alvo}"' + (f" --changed {args.changed}"
                                                    if args.changed is not None else "")
    if report_json:
        save_text(report_json, json.dumps(to_dict(result), ensure_ascii=False, indent=2))
    if report_md:
        save_text(report_md, to_markdown(result))
    if report_html:
        save_text(report_html, to_html(result))
    if sarif_out:
        save_text(sarif_out, json.dumps(to_sarif(result), ensure_ascii=False, indent=2))
    if ai_prompt:
        prompt = to_ai_prompt(result, rerun)
        if ai_prompt == "-":
            print(f"\n{C.CYAN}--- {T('texto para a IA corrigir')} ---{C.END}")
            print(prompt)
        else:
            save_text(ai_prompt, prompt)

    # Nada foi conferido: não pode sair com 0 (o CI ficaria verde sem checar nada).
    # Com --strict, scanner com erro continua sendo REPROVOU (1).
    if result.nada_rodou and result.failed and not result.strict_failed:
        print(f"\n{C.YELLOW}{T('Nenhum scanner terminou.')}{C.END} "
              + T("Resolva o erro acima ou aumente o tempo limite (--timeout). "
                  "Código de saída: 3."))
        return 3
    if not result.ran and not result.failed:
        print(f"\n{C.YELLOW}{T('Nenhum scanner rodou.')}{C.END} "
              + T("Instale pelo menos um (ex: pip install bandit) ou verifique a opção --only."))
        return 3

    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
