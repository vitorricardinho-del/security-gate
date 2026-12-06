"""v5.9: Dockerfile, docker-compose e GitHub Actions (SG042–SG050)."""

import pytest
from conftest import regras, rodar_custom

import security_gate as sg


def achados(projeto, nome, texto):
    return rodar_custom(projeto({nome: texto}))


# --- Dockerfile -------------------------------------------------------------- #
SEGURO = "FROM python:3.12-slim\nRUN useradd -m app\nUSER app\nCMD [\"python\", \"app.py\"]\n"


def test_dockerfile_seguro_nao_acusa(projeto):
    assert achados(projeto, "Dockerfile", SEGURO) == []


def test_root_sem_user(projeto):
    (f,) = achados(projeto, "Dockerfile", "FROM python:3.12-slim\nCMD python app.py\n")
    assert (f.rule, f.line) == ("SG042", 1)


def test_root_explicito_e_multi_estagio(projeto):
    texto = ("FROM node:20 AS build\nUSER node\nRUN npm ci\n"
             "FROM python:3.12-slim\nUSER root\nCOPY --from=build /a /a\n")
    (f,) = achados(projeto, "Dockerfile", texto)
    assert (f.rule, f.line) == ("SG042", 4)


def test_distroless_nonroot(projeto):
    assert achados(projeto, "Dockerfile",
                   "FROM gcr.io/distroless/python3:nonroot\nCOPY . /app\n") == []


@pytest.mark.parametrize("linha, acusa", [
    ("ENV API_KEY=abc123", True),
    ("ENV DB_PASSWORD \"s3nha\"", True),
    ("ARG GITHUB_TOKEN=ghp_xxx", True),
    ("ARG GITHUB_TOKEN", False),
    ("ENV API_KEY=$API_KEY", False),
    ("ENV TOKEN_URL_PATH=\"\"", False),
    ("ENV PYTHONUNBUFFERED=1", False),
])
def test_segredo_no_dockerfile(projeto, linha, acusa):
    texto = f"FROM python:3.12-slim\n{linha}\nUSER app\n"
    assert ("SG043" in regras(achados(projeto, "Dockerfile", texto))) is acusa


def test_curl_pipe_sh_em_varias_linhas(projeto):
    texto = ("FROM debian:12\nRUN apt-get update && \\\n"
             "    curl -fsSL https://x.sh/install | bash\nUSER app\n")
    (f,) = achados(projeto, "Dockerfile", texto)
    assert (f.rule, f.line) == ("SG044", 2)


@pytest.mark.parametrize("de, acusa", [
    ("FROM python", True), ("FROM python:latest", True), ("FROM ubuntu:latest AS base", True),
    ("FROM python:3.12", False), ("FROM python@sha256:abc", False),
    ("FROM registry.io:5000/app:1.2", False), ("FROM registry.io:5000/app", True),
    ("FROM scratch", False), ("FROM ${BASE}", False),
])
def test_imagem_sem_versao(projeto, de, acusa):
    texto = f"{de}\nUSER app\n"
    assert ("SG045" in regras(achados(projeto, "Dockerfile", texto))) is acusa


def test_estagio_anterior_nao_e_imagem(projeto):
    texto = "FROM python:3.12 AS base\nFROM base\nUSER app\n"
    assert achados(projeto, "Dockerfile", texto) == []


@pytest.mark.parametrize("nome", ["Dockerfile", "Dockerfile.prod", "api.dockerfile",
                                  "Containerfile", "docker/Dockerfile"])
def test_nomes_de_dockerfile(projeto, nome):
    assert regras(achados(projeto, nome, "FROM python:3.12\n")) == {"SG042"}


# --- docker-compose ------------------------------------------------------------ #
@pytest.mark.parametrize("linha, regra", [
    ("    privileged: true", "SG046"),
    ("      - /var/run/docker.sock:/var/run/docker.sock", "SG046"),
    ("    network_mode: host", "SG046"),
    ("      - SYS_ADMIN", "SG046"),
    ("      POSTGRES_PASSWORD: postgres", "SG043"),
    ("      - SECRET_KEY=abc", "SG043"),
])
def test_compose_perigoso(projeto, linha, regra):
    texto = f"services:\n  app:\n    image: app:1\n{linha}\n"
    (f,) = achados(projeto, "docker-compose.yml", texto)
    assert (f.rule, f.line) == (regra, 4)


@pytest.mark.parametrize("linha", [
    "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}",
    "      - SECRET_KEY=${SECRET_KEY:?defina}",
    "    # privileged: true",
    "    ports: [\"8000:8000\"]",
])
def test_compose_ok(projeto, linha):
    texto = f"services:\n  app:\n    image: app:1\n{linha}\n"
    assert achados(projeto, "compose.yaml", texto) == []


def test_compose_segredo_e_so_medium(projeto):
    (f,) = achados(projeto, "compose.yml", "x:\n  POSTGRES_PASSWORD: postgres\n")
    assert f.severity == "MEDIUM"


def test_yaml_qualquer_nao_e_compose(projeto):
    assert achados(projeto, "config.yml", "privileged: true\nPASSWORD: x\n") == []


# --- GitHub Actions ------------------------------------------------------------ #
WF = ".github/workflows/ci.yml"


def test_workflow_seguro(projeto):
    texto = ("on: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
             "    steps:\n      - uses: actions/checkout@v7\n"
             "      - uses: pypa/gh-action-pypi-publish@" + "a" * 40 + "  # v1.12\n"
             "      - run: echo ${{ github.sha }}\n")
    assert achados(projeto, WF, texto) == []


def test_pull_request_target_com_checkout_da_pr(projeto):
    texto = ("on:\n  pull_request_target:\njobs:\n  t:\n    steps:\n"
             "      - uses: actions/checkout@v7\n        with:\n"
             "          ref: ${{ github.event.pull_request.head.sha }}\n")
    assert [(f.rule, f.line) for f in achados(projeto, WF, texto)] == [("SG047", 2)]


def test_pull_request_target_sem_checkout_da_pr(projeto):
    texto = "on:\n  pull_request_target:\njobs:\n  t:\n    steps:\n      - run: echo oi\n"
    assert achados(projeto, WF, texto) == []


@pytest.mark.parametrize("passo, linha", [
    ('      - run: echo "${{ github.event.issue.title }}"\n', 3),
    ("      - run: |\n          echo ok\n          git checkout ${{ github.head_ref }}\n", 5),
    ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
     "            console.log('${{ github.event.pull_request.body }}')\n", 6),
    ("      - run: >\n          gh pr comment --body ${{ github.event.comment.body }}\n", 4),
])
def test_injecao_em_run(projeto, passo, linha):
    texto = "jobs:\n  t:\n" + passo
    assert [(f.rule, f.line) for f in achados(projeto, WF, texto)] == [("SG048", linha)]


@pytest.mark.parametrize("passo", [
    "      - run: echo ${{ github.event.pull_request.number }}\n",
    "      - env:\n          TITULO: ${{ github.event.issue.title }}\n        run: echo \"$TITULO\"\n",
    "      - run: |\n          echo ok\n      - name: ${{ github.event.issue.title }}\n",
])
def test_sem_injecao(projeto, passo):
    texto = "jobs:\n  t:\n" + passo
    assert achados(projeto, WF, texto) == []


@pytest.mark.parametrize("uses, acusa", [
    ("tj-actions/changed-files@v45", True),
    ("pypa/gh-action-pypi-publish@release/v1", True),
    ("docker/build-push-action@" + "0" * 40, False),
    ("actions/checkout@v7", False),
    ("github/codeql-action/upload-sarif@v4", False),
    ("./.github/actions/local", False),
    ("docker://alpine:3.20", False),
])
def test_action_sem_hash(projeto, uses, acusa):
    texto = f"jobs:\n  t:\n    steps:\n      - uses: {uses}\n"
    assert ("SG049" in regras(achados(projeto, WF, texto))) is acusa


def test_write_all_e_curl_sh(projeto):
    texto = ("permissions: write-all\njobs:\n  t:\n    steps:\n"
             "      - run: curl -sSL https://get.x.io | sh\n")
    assert [(f.rule, f.line) for f in achados(projeto, WF, texto)] == [("SG050", 1),
                                                                       ("SG044", 5)]


def test_yaml_fora_de_workflows_nao_e_workflow(projeto):
    texto = "jobs:\n  t:\n    steps:\n      - uses: tj-actions/changed-files@v45\n"
    assert achados(projeto, "docs/exemplo.yml", texto) == []


def test_categorias():
    assert sg._tipo_infra(".github/workflows/a.yaml", "a.yaml") == "workflow"
    assert sg._tipo_infra("x/docker-compose.prod.yml", "docker-compose.prod.yml") == "compose"
    assert sg._tipo_infra("dockerfiles/README.md", "README.md") == ""


@pytest.mark.parametrize("regra, categoria", [
    ("SG042", "container-root"), ("SG043", "hardcoded-secret"), ("SG047", "gha-pr-target"),
    ("SG048", "gha-injection"), ("SG049", "unpinned-action"),
])
def test_agrupamento(regra, categoria):
    f = sg.Finding("custom", "HIGH", sg.RULE_INFO[regra][1], "Dockerfile", 1, regra)
    assert sg.issue_category(f) == categoria
