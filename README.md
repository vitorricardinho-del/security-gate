# Security Gate 🔒

[![testes](https://github.com/vitorricardinho-del/security-gate/actions/workflows/tests.yml/badge.svg)](https://github.com/vitorricardinho-del/security-gate/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/security-gate)](https://pypi.org/project/security-gate/)

Portão de segurança para código. Roda várias ferramentas de teste de
segurança sobre um projeto, junta os resultados e decide: **PASSOU** ou
**REPROVOU**.

```
código → escanear → decidir (política) → PASSOU / REPROVOU (+ relatório)
```

Se reprovar, ele lista o que corrigir e termina com **exit code 1**: serve para
parar um pipeline, um `git commit` ou um loop de correção com IA. Se passar,
sai com **0**.

> É uma triagem forte de segurança: pega falhas conhecidas. Não é uma garantia
> absoluta; continue revisando o que importa.

> **English:** Security Gate runs several security scanners on a project,
> merges the results and decides **PASSED** or **FAILED** (exit code 1 on
> failure). Use `--lang en` (or `SECURITY_GATE_LANG=en`, or `lang = "en"` in
> `security_gate.toml`) for English messages, reports and hints:
> `pip install "security-gate[scanners]"` then `security-gate . --lang en`.

## Sumário

- [Destaques](#destaques)
- [Instalação](#instalação)
- [Uso rápido](#uso-rápido)
- [Como o gate decide](#como-o-gate-decide)
- [Scanners](#scanners)
- [Regras próprias](#regras-próprias)
- [Falsos alarmes e exceções](#falsos-alarmes-e-exceções)
- [Projeto que já existe: baseline](#projeto-que-já-existe-baseline)
- [Só o que mudou: `--changed`](#só-o-que-mudou---changed)
- [Relatórios](#relatórios)
- [Integrações](#integrações): GitHub Actions, pre-commit, loop com IA
- [Supabase ao vivo](#supabase-ao-vivo)
- [Configuração (`security_gate.toml`)](#configuração-security_gatetoml)
- [Idioma](#idioma)
- [Referência da linha de comando](#referência-da-linha-de-comando)
- [Qualidade medida](#qualidade-medida)
- [Desenvolvimento](#desenvolvimento)
- [Segurança](#segurança)

## Destaques

- **6 scanners num comando só**: regras próprias + bandit, semgrep, pip-audit,
  osv-scanner e gitleaks. Usa os que estiverem instalados e pula o resto.
- **58 regras próprias** para Flask, Supabase, Node/Express, front-end
  (React, Vue, Svelte, Angular), Docker e GitHub Actions, cada uma com dica de
  correção e classificada por **CWE** e **OWASP Top 10**.
- **18 regras de fluxo de dado (taint)** no semgrep: seguem o dado da
  requisição até SQL, shell, arquivo, URL, template...
- **Dependências priorizadas pela exploração real**: CVE no catálogo **KEV** da
  CISA vira CRITICAL e **EPSS** alto vira HIGH.
- **RLS do Supabase** nas migrações `.sql` e **ao vivo**, testando o banco como
  um visitante (só leitura).
- **Pouco ruído**: junta o mesmo problema apontado por vários scanners,
  respeita o `.gitignore`, rebaixa achados de teste e de exemplo, ignora
  bibliotecas copiadas.
- **Baseline** (só problema novo reprova), **`--changed`** (só o que mudou no
  git) e exceções na própria linha do código, com **prazo de validade** e
  responsável.
- **GitHub Action de uma linha** (`uses: vitorricardinho-del/security-gate@v5`),
  com resumo na execução e SARIF na aba Security.
- **Relatórios** no terminal, Markdown, JSON, HTML interativo, **SARIF**
  (VS Code e aba Security do GitHub) e texto pronto para a IA corrigir.
- **Pronto para CI**: workflow do GitHub Actions em um comando, hook de
  pre-commit e exit codes estáveis.
- Português (padrão) ou inglês. Funciona no Windows, Linux e Mac.

## Instalação

Precisa de Python 3.10 ou mais novo.

```bash
pip install security-gate              # só o gate (regras próprias)
pip install "security-gate[scanners]"  # + bandit, pip-audit e semgrep
```

**Recomendado:** instale num ambiente separado, para os scanners não trocarem
versões de pacotes que outros programas seus usam. O jeito mais simples é o
`pipx`, que cria esse ambiente sozinho e deixa o comando disponível em
qualquer pasta:

```bash
pip install pipx
pipx install "security-gate[scanners]"
```

O gitleaks e o osv-scanner não vêm pelo pip: são binários próprios.

```bash
# gitleaks (segredos vazados)
# Windows: baixe em https://github.com/gitleaks/gitleaks/releases
# Linux/Mac: brew install gitleaks  (ou baixe o binário)

# osv-scanner (dependências Python + JavaScript)
# Windows: baixe o .exe em https://github.com/google/osv-scanner/releases,
#          renomeie para osv-scanner.exe e coloque numa pasta do PATH
```

Sem instalar nada: o `security_gate.py` é um arquivo único e roda sozinho com
`python security_gate.py .`. É assim que o CI gerado pelo `--init-ci` usa o
gate.

## Uso rápido

```bash
security-gate .                                  # escaneia a pasta atual
security-gate /caminho/do/projeto                # outro projeto
security-gate . --exclude                        # ignora venv, node_modules, .git...
security-gate . --only bandit gitleaks           # só alguns scanners
security-gate . --fail-on MEDIUM HIGH CRITICAL   # política mais rígida
security-gate . --report-html relatorio.html     # relatório para abrir no navegador
security-gate . --ai-prompt corrigir.txt         # texto pronto para a IA corrigir
security-gate --self-test                        # testa a lógica sem nenhum scanner
```

Para um projeto novo, o fluxo recomendado é:

```bash
security-gate . --init-config   # cria o security_gate.toml (uma vez)
security-gate .                 # daí em diante ele lê a configuração sozinho
```

Sem o comando instalado, troque `security-gate` por `python security_gate.py`.

## Como o gate decide

### Política

Severidades: `INFO < LOW < MEDIUM < HIGH < CRITICAL`.

Por padrão o gate **reprova se achar `HIGH` ou `CRITICAL`** e só avisa para
`MEDIUM` e `LOW`. Mude com `--fail-on` ou `fail_on` no `security_gate.toml`.

Se um scanner instalado **dá erro ou estoura o tempo**, ele não vira "0
achados": aparece em "Com erro", com o motivo, e o resultado vira
**⚠ INCOMPLETO** no lugar de PASSOU (no JSON, `"incompleto": true`). Se
outros scanners terminaram, o código de saída continua `0`, e com `--strict`
isso reprova. Se **nenhum** terminou, nada foi conferido e o código é `3`.

### Exit codes

| Código | Significado |
|--------|-------------|
| `0` | PASSOU, ou INCOMPLETO sem `--strict` (parte dos scanners com erro ou parcial) |
| `1` | REPROVOU (achou algo que a política barra, ou scanner com erro em `--strict`) |
| `2` | Erro de uso (caminho ou severidade inválida) |
| `3` | Nada foi conferido: nenhum scanner rodou (instale ao menos um) ou todos deram erro |

### Desempenho

Os scanners rodam todos ao mesmo tempo, com limite de 300s cada.
No pip-audit e no osv-scanner, até 60s desse limite ficam guardados para a
consulta reserva (veja [Scanners](#scanners)).

```bash
security-gate . --timeout 120   # corta o scanner que passar de 120s
security-gate . --jobs 1        # um scanner por vez
```

## Scanners

| Scanner | O que faz | Como instalar |
|---------|-----------|---------------|
| `custom` | Regras próprias do gate ([lista](#regras-próprias)) | **Embutido** |
| `bandit` | Falhas no código Python | `pip` (extra `[scanners]`) |
| `semgrep` | Regras multi-linguagem + [fluxo de dado](#fluxo-de-dado-taint-no-semgrep) | `pip` (extra `[scanners]`) |
| `pip-audit` | Dependências Python com vulnerabilidade | `pip` (extra `[scanners]`) |
| `osv-scanner` | Dependências Python **e** JavaScript (base OSV do Google) | binário |
| `gitleaks` | Segredos vazados (API keys, senhas, tokens) | binário |

Detalhes que valem saber:

- **Dependências sem repetição.** O pip-audit e o osv-scanner chamam a mesma
  falha por nomes diferentes (`PYSEC-...`, `GHSA-...`). O gate junta o que tem
  o mesmo id ou CVE no mesmo pacote.
- **Dependências claras.** Cada achado aponta a **linha** do pacote no
  `requirements.txt` / `package.json` / `pyproject.toml`, diz se a dependência
  é **indireta** e **para qual versão atualizar**. No fim vem um resumo:

  ```
  Dependências vulneráveis (resumo):
    • pillow 10.2.0: 52 falha(s), pior CRITICAL → atualize para 13.0.0 ou mais nova
    • flask-cors 4.0.0: 5 falha(s), pior HIGH → atualize para 6.0.0 ou mais nova
  ```

- **Prioridade pela exploração real (CISA KEV e EPSS).** Nem toda CVE é
  igual. Para cada dependência vulnerável com CVE, o gate consulta:
  - o catálogo **KEV** da CISA (vulnerabilidades que já estão sendo exploradas
    de verdade): se a CVE está lá, o achado vira **CRITICAL**;
  - o **EPSS** do FIRST (chance de a falha ser explorada nos próximos 30 dias):
    a partir de 10% (`epss_threshold`), o achado vira pelo menos **HIGH**.

  Uma dependência MEDIUM explorada ativamente passa a reprovar. O gate nunca
  rebaixa e mostra de onde veio a mudança:

  ```
  [CRITICAL] (osv-scanner) [GHSA-jfh8-c2jp-5v3q] log4j-core 2.14.1 ...
             ⚠ explorada ativamente (CISA KEV) · EPSS 94.4% de chance de exploração em 30 dias · era MEDIUM
  ```

  Só consulta a internet quando há dependência vulnerável com CVE, e guarda a
  resposta por 1 dia (pasta de cache do usuário; mude com
  `SECURITY_GATE_CACHE`). Sem internet, usa a última cópia ou segue sem a
  informação, com aviso: o gate nunca quebra por isso. Vai para o JSON
  (`kev`, `epss`, `original_severity`), o SARIF, o HTML, o Markdown e o texto
  para a IA. Desligue com `--no-exploit-intel` ou `exploit_intel = false`.
  Baseline e exceções continuam valendo como antes.
- **pip-audit só audita o projeto**: usa o `requirements.txt` ou o
  `pyproject.toml` (com `[project]`) e pula com aviso se não houver nenhum.
  Para Poetry, Pipfile e lockfiles, o osv-scanner cobre.
- **Versões que não combinam.** Quando as bibliotecas do projeto conflitam
  entre si, o pip testa uma versão atrás da outra e pode não terminar. Nesse
  caso o gate confere o que dá e o resultado fica **INCOMPLETO**, dizendo o
  que faltou: o pip-audit consulta só as versões exatas (`==`) e lista as
  bibliotecas sem conferir; o osv-scanner consulta só o que está escrito nos
  arquivos, sem as indiretas.
- **semgrep com a telemetria desligada.** Com `SEMGREP_SEND_METRICS=off`, o
  `--config auto` não funciona. O gate usa então pacotes fixos (`p/flask`,
  `p/python`, `p/javascript`, `p/security-audit`), sem enviar métricas.
- **gitleaks roda com `--redact`**: o segredo nunca é gravado em disco pelo
  gate.

## Regras próprias

Feitas para os erros mais comuns em apps web modernos. Cada achado vem com
uma dica de como corrigir e com a classificação padrão da indústria:
**CWE** (catálogo de fraquezas do MITRE) e categoria do **OWASP Top 10 2021**.
Veja todas, com a classificação, no terminal:

```bash
security-gate --list-rules
```

```
SG004  [HIGH    ]  CWE-89    A03:2021  SQL montado com f-string/concatenação (risco de SQL injection)
```

A classificação também vem do bandit e do semgrep (quando a regra deles
informa), e é preenchida para segredo vazado (gitleaks: CWE-798, A07) e
dependência vulnerável (CWE-1395, A06). Ela aparece no terminal, no Markdown,
no HTML (com link para a página da CWE), no JSON (campos `cwe` e `owasp`), no
texto para a IA e no SARIF, com as tags `external/cwe/cwe-089` que o GitHub
usa na aba Security.

### Python e Flask

| Regra | Gravidade | O que pega |
|-------|-----------|------------|
| SG001 | HIGH | `debug=True` no Flask (também com `app.run(` quebrado em várias linhas) |
| SG002 | HIGH | `SECRET_KEY` fixa no código |
| SG003 | HIGH | chave do Supabase escrita no código Python |
| SG004 | HIGH | SQL montado com f-string/concatenação (também numa variável antes do `execute()`) |
| SG005 | HIGH | `render_template_string` com texto montado (SSTI) |
| SG006 | MEDIUM | uso de `render_template_string` (confira) |
| SG007 | MEDIUM | CORS aberto para qualquer site |
| SG008 | MEDIUM | cookie de sessão sem `SECURE`/`HTTPONLY` |
| SG009 | MEDIUM | `verify=False` (SSL desligado) |
| SG010 | MEDIUM | `\|safe` dentro de `{{ ... }}` / `{% ... %}` no Jinja (XSS). `\| tojson \| safe` não conta. |
| SG011 | CRITICAL | chave de API OpenAI/Gemini/Anthropic/Stripe no código |
| SG014 | HIGH | `.env` existe mas não está no `.gitignore` |
| SG015 | MEDIUM | rota `/admin` sem decorator de login |
| SG016 | HIGH | comando do sistema montado com texto (`os.system(f"...")`, `shell=True`) |
| SG017 | HIGH | `eval`/`exec` com dado do usuário |
| SG018 | HIGH | `pickle.loads(request...)` ou `yaml.load` sem `SafeLoader` (`ruamel.yaml` não conta) |
| SG019 | HIGH | verificação do JWT desligada (`verify_signature: False`, alg `none`) |
| SG020 | MEDIUM | `redirect(request.args...)` (open redirect) |
| SG021 | HIGH | caminho de arquivo vindo do usuário em `send_file`/`open`/`os.path.join` (path traversal) |
| SG022 | MEDIUM | upload salvo com `arquivo.filename` sem `secure_filename` |
| SG028 | MEDIUM | rotas POST/PUT/DELETE com login por sessão e **sem proteção CSRF** |
| SG029 | MEDIUM | rota de login **sem limite de tentativas** |
| SG030 | LOW | app sem **cabeçalhos de segurança** (CSP / `X-Frame-Options`) |
| SG054 | HIGH | `autoescape` desligado no Jinja/Swig e similares (XSS) |

As regras SG028 a SG030 olham **o projeto todo**: a proteção pode estar em
outro arquivo, e o gate procura em todos (até no modo `--changed`). Valem como
proteção:

- SG028: `CSRFProtect`, `FlaskForm` ou `SESSION_COOKIE_SAMESITE = 'Lax'`/`'Strict'`.
  APIs que usam token, e não sessão, não são acusadas.
- SG029: `flask-limiter` valendo para a rota (`@limiter.limit`,
  `default_limits` ou `RATELIMIT_DEFAULT`; só ter o pacote não basta), um
  contador próprio de tentativas na rota, ou responder **429** (na rota, numa função que ela chama, num decorator
  ou num `before_request`), com qualquer nome.
- SG030: `flask-talisman`, `after_request` ou `<meta>` de CSP no template.

### Supabase

| Regra | Gravidade | O que pega |
|-------|-----------|------------|
| SG012 | HIGH | menção a `service_role` no front-end |
| SG013 | CRITICAL | chave **service_role** do Supabase dentro do front-end |
| SG023 | HIGH | `.sql`: `create table` sem `enable row level security` |
| SG024 | HIGH | `.sql`: `disable row level security` |
| SG025 | HIGH | `.sql`: policy `using (true)` para anon/public (MEDIUM se for só leitura ou só usuários logados alterando, inclusive com `auth.uid() is not null`) |
| SG026 | MEDIUM | `.sql`: função `security definer` sem `set search_path` |
| SG027 | MEDIUM | `.sql`: `grant` de insert/update/delete/all para `anon` ou `public` |
| SG031 | MEDIUM | bucket do Storage **público** (SQL, `createBucket(..., { public: true })`, `create_bucket(...)`) |
| SG032 | HIGH | **chave secreta em variável pública** (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_` com `SERVICE_ROLE`, `SECRET`, `PRIVATE` ou `PASSWORD` no nome) |
| SG051 | HIGH / CRITICAL | ao vivo: o visitante **lê linhas** de uma tabela ([veja](#supabase-ao-vivo)) |
| SG052 | MEDIUM | ao vivo: o visitante **lista os arquivos** de um bucket |
| SG056 | HIGH | `.sql`: `create view` sem `with (security_invoker = true)`: a view **passa por cima do RLS** (MEDIUM se ela já filtra por `auth.uid()`) |
| SG057 | HIGH | `.sql`: policy que decide por **`user_metadata`**, que o próprio usuário edita (use `app_metadata`) |
| SG058 | MEDIUM | `.sql`: **view materializada** no schema `public`, que não tem RLS (HIGH se lê `auth.users`) |

Sobre as migrações `.sql`:

- O `enable row level security` pode estar em outra migração: o gate olha
  todas juntas.
- O SG023 só vale em projeto que usa Supabase (dependência, `.env`, pasta
  `supabase/` ou SQL com `auth.uid()`, `to anon`, `storage.buckets`...).
  SQLite, Prisma ou Postgres atrás de back-end próprio não são acusados.
- No SG056, o `alter view ... set (security_invoker = true)` também pode estar
  em outro arquivo. Em migrações numeradas a ordem conta: um `create or replace
  view` posterior, sem a opção, desliga a proteção e volta a ser acusado.
- Ligou o RLS pelo painel? Marque a linha com `-- gate: ignore SG023` ou use
  o [`--supabase-live`](#supabase-ao-vivo), que confere o banco de verdade.
- O SG032 lê os arquivos `.env*`, mesmo os que estão no `.gitignore`: o build
  coloca o valor no JavaScript que vai para o navegador.

### Front-end (JavaScript, TypeScript, React, Vue, Svelte, Angular)

Também olham o `<script>` dentro dos templates `.html`.

| Regra | Gravidade | O que pega |
|-------|-----------|------------|
| SG033 | MEDIUM | **XSS**: dado dinâmico em `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `$(...).html(x)`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `bypassSecurityTrustHtml`. Texto fixo (também somado ou em `cond ? 'a' : 'b'`) e `DOMPurify.sanitize(...)` não contam. |
| SG034 | HIGH | `eval(...)`, `new Function(...)`, `setTimeout('texto')`. Em `.html`, só dentro de `<script>` e atributos `on...=`. |
| SG035 | MEDIUM | token, JWT ou senha guardado no `localStorage` / `sessionStorage` |
| SG036 | MEDIUM | `addEventListener('message', ...)` que não confere `event.origin` (Web Worker não conta) |
| SG037 | MEDIUM | `postMessage(dados, '*')` |
| SG038 | MEDIUM | `<script src="https://cdn...">` **sem `integrity`** (SRI). Ignora serviços que não aceitam SRI (Google Analytics, Stripe, reCAPTCHA...). |
| SG039 | MEDIUM | open redirect no navegador: `location.href = ...get('next')`, `router.push(query.returnTo)` |
| SG040 | LOW | `fetch('http://...')`, `axios`, `WebSocket('ws://...')` sem criptografia (localhost não conta) |
| SG041 | LOW | source maps públicos: `productionBrowserSourceMaps: true` (Next) ou `sourcemap: true` (Vite) |

### Back-end JavaScript (Node/Express)

| Regra | Gravidade | O que pega |
|-------|-----------|------------|
| SG053 | HIGH | filtro `$where` do Mongo montado com texto (NoSQL injection) |
| SG054 | HIGH | `autoescape: false` no motor de template (XSS) |
| SG055 | HIGH | segredo de sessão/cookie/JWT fixo no código |

### Infraestrutura (Docker e GitHub Actions)

Lê `Dockerfile` (também `Dockerfile.prod`, `*.dockerfile`, `Containerfile`),
`docker-compose*.yml` / `compose*.yaml` e `.github/workflows/*.yml`.

| Regra | Gravidade | O que pega |
|-------|-----------|------------|
| SG042 | MEDIUM | **container como root**: Dockerfile sem `USER` (ou com `USER root`) no último estágio |
| SG043 | HIGH | **segredo fixo** em `ENV`/`ARG` do Dockerfile. No docker-compose, senha fixa vira MEDIUM; `${VARIAVEL}` não conta. |
| SG044 | MEDIUM | `curl ... \| sh` (baixa e executa script sem conferir) |
| SG045 | LOW | imagem base sem versão (`FROM python` ou `:latest`) |
| SG046 | HIGH | compose com `privileged: true`, `docker.sock`, `network_mode: host`, `pid: host` ou `SYS_ADMIN` |
| SG047 | HIGH | `pull_request_target` + checkout do código da PR (o código de qualquer um roda com os segredos do repositório) |
| SG048 | HIGH | **injeção de comando no Actions**: `${{ github.event.issue.title }}`, `github.head_ref` etc. dentro de `run:` ou `script:` |
| SG049 | MEDIUM | action de terceiro presa por etiqueta (`@v3`) e não pelo hash do commit (`actions/*` e `github/*` não contam) |
| SG050 | MEDIUM | `permissions: write-all` |

### Fluxo de dado (taint) no semgrep

As regras próprias leem linha por linha. Com o semgrep instalado, o gate
também passa a ele **18 regras de fluxo de dado**: elas seguem o que vem da
requisição (`request.args`, `request.form`, `req.query`, `req.body`,
parâmetro da rota...) por variáveis e concatenações até um ponto perigoso:

```python
nome = request.args.get("nome")
sql = "SELECT * FROM users WHERE nome = '" + nome + "'"
cur.execute(sql)                                          # <- apontado aqui
```

O que foi limpo no caminho (`int(...)`, `secure_filename(...)`,
`path.basename(...)`, `url_for(...)`, `String(...)`...) e consultas com
parâmetro não são apontados.

| Regra | Gravidade | Para onde o dado vai |
|---|---|---|
| `sg-taint-py-sqli` / `sg-taint-js-sqli` | HIGH | SQL montado como texto (`execute`, `raw`, `text`, `db.query`, `$queryRawUnsafe`...) |
| `sg-taint-py-cmdi` / `sg-taint-js-cmdi` | HIGH | shell (`os.system`, `shell=True`, `child_process.exec`) |
| `sg-taint-py-ssti` | HIGH | `render_template_string` / `jinja2.Template` |
| `sg-taint-py-path` / `sg-taint-js-path` | HIGH | caminho de arquivo (`open`, `send_file`, `fs.readFile`, `res.sendFile`) |
| `sg-taint-py-eval` / `sg-taint-js-eval` | HIGH | `eval`, `exec`, `new Function`, `vm.run*` |
| `sg-taint-py-deserial` | HIGH | `pickle.loads`, `yaml.load` sem `SafeLoader` |
| `sg-taint-py-ssrf` / `sg-taint-js-ssrf` | MEDIUM | URL que o servidor acessa (`requests`, `httpx`, `fetch`, `axios`, `needle`, `superagent`...) |
| `sg-taint-py-redirect` / `sg-taint-js-redirect` | MEDIUM | `redirect(...)` / `res.redirect(...)` |
| `sg-taint-js-xss` | MEDIUM | `res.send(...)` com HTML montado com o dado |
| `sg-taint-js-nosqli` | MEDIUM | filtro do Mongo/Mongoose (`User.findOne({ senha: req.body.senha })`) |
| `sg-taint-js-postgrest` | MEDIUM | texto do `.or()` / `.filter()` do Supabase |

```bash
security-gate . --no-taint                           # roda o semgrep sem elas
security-gate --export-semgrep-rules regras.yaml     # para usar no semgrep direto
```

O fluxo é seguido dentro de cada função (a versão grátis do semgrep não segue
de uma função para outra). Cada regra tem exemplos de "deve apontar" e "não
pode apontar" em `tests/fixtures/taint/`, conferidos com o semgrep de verdade
no CI.

### O que o gate faz para evitar alarme falso

- **Mesmo problema, um item só.** Quando o gate, o bandit e o semgrep apontam
  o mesmo problema na mesma linha, o relatório mostra um item com a maior
  gravidade e `também apontado por: bandit B608, semgrep ...`. Para ver cada
  scanner separado: `--no-group` (ou `group = false`). O SARIF continua com um
  resultado por scanner.
- **Respeita o `.gitignore`.** O que o git ignora não vai para o GitHub, então
  não reprova. O relatório mostra quantos achados ficaram de fora. Para incluir:
  `--no-gitignore` (ou `gitignore = false`).
- **Teste e exemplo só avisam.** Achados em arquivos de teste (`tests/`,
  `test_*.py`, `*.spec.ts`...) e em `examples/`, `samples/`, `demo/`,
  `tutorial/` viram `LOW`, para as regras próprias, o bandit e o semgrep.
  Para tratar exemplos como produção: `--no-exclude-examples` (ou
  `exclude_examples = false`).
- **Bibliotecas copiadas** (`*.min.js`, `vendor/`, jquery.js, bundles
  minificados) só são checadas para segredo vazado.
- **Pastas de build e dependências** (`node_modules`, `.next`, `.nuxt`,
  `.svelte-kit`, `.output`, `.vercel`, `.turbo`, `coverage`, virtualenvs) são
  ignoradas.
- **Em Python, docstrings e comentários não contam.**
- **Variável chamada `sh` não é a biblioteca `sh`.** As regras `python.sh.*` do
  semgrep só contam quando o arquivo importa essa biblioteca (ou quando não dá
  para ter certeza).

Regras de **segredo vazado** são a exceção a tudo isso: continuam olhando
comentários, testes e exemplos. Uma chave num comentário vazou do mesmo jeito.

## Falsos alarmes e exceções

**Na própria linha do código** (o jeito recomendado), na linha do achado ou na
de cima:

```python
app.secret_key = "teste"  # gate: ignore SG002 (só no ambiente de teste)

# gate: ignore SG001 -- servidor só roda local
app.run(debug=True)
```

Sem regra (`# gate: ignore`) ignora qualquer achado da linha. Funciona com
`#`, `//`, `--` e `<!-- -->`. **Sempre escreva o motivo.**

**Pela linha de comando ou pelo `security_gate.toml`:**

```bash
security-gate . --ignore SG015:app.py
```

```toml
[gate]
ignore = [
  "B101",             # a regra no projeto todo
  "SG001:app.py",     # só nesse arquivo
  "SG001:app.py:12",  # só nessa linha
]

[custom]
disable = ["SG006"]   # desliga uma regra própria
```

### Exceção com prazo de validade

Exceção "para sempre" vira dívida esquecida. Dê um prazo e um responsável:
depois da data, a exceção **deixa de valer** e o achado volta a contar (e a
reprovar, se for grave).

```python
# gate: ignore SG001 until=2027-03-01 owner=vitor (só roda local até a migração)
app.run(debug=True)
```

No `security_gate.toml`, em texto ou em tabela (`reason` é só para registro):

```toml
[gate]
ignore = [
  "SG015:app.py until=2027-03-01 owner=vitor",
  { rule = "SG002:config.py", until = 2027-06-30, owner = "ana", reason = "chave de teste" },
]
```

Na linha de comando, use aspas: `--ignore "SG015:app.py until=2027-03-01"`.

| Situação | O que acontece |
|---|---|
| Sem `until` | vale sempre (como antes) |
| Dentro do prazo | vale normalmente |
| Vence em até 30 dias | vale, mas o relatório avisa: "Exceções que vencem em até 30 dias" |
| Venceu | **não vale**: o achado volta com a marca `[exceção vencida em 2027-03-01]` |
| Data inválida | **não vale** (use `AAAA-MM-DD`): o achado volta com `[exceção com data inválida: ...]` |

As exceções vencidas e as que vencem em breve aparecem no terminal, no
Markdown, no HTML e no JSON (campo `excecoes_com_validade`), com o local e o
responsável. `expires=` funciona como sinônimo de `until=`. O `owner` não
pode ter espaço (use `owner=vitor` ou `owner=time-api`).

## Projeto que já existe: baseline

Para adotar o gate num projeto com problemas antigos sem travar tudo:
**só problema NOVO reprova**.

```bash
security-gate . --baseline-create   # 1x: registra os problemas de hoje
security-gate .                     # daqui pra frente: só os novos reprovam
security-gate . --no-baseline       # ver tudo de novo
```

Cria o `security_gate_baseline.json` na raiz do projeto, usado sozinho se
existir. O gate reconhece o problema antigo mesmo que a linha mude de lugar e
avisa quando você corrige algum deles. O baseline não depende do idioma.

> Crie o baseline **depois** de instalar os scanners que vai usar. Se instalar
> um scanner novo depois, os achados dele vão contar como "novos": rode
> `--baseline-create` de novo.

## Só o que mudou: `--changed`

Precisa ser um repositório git.

```bash
security-gate . --changed        # mudanças desde o último commit
security-gate . --changed main   # tudo que difere da branch main
```

Analisa só arquivos alterados e novos. Os scanners de dependência (pip-audit,
osv-scanner) só rodam se `requirements.txt`, `package.json` etc. mudaram.
Ideal para o pre-commit e para o loop com IA.

## Relatórios

```bash
security-gate . --report-md relatorio.md
security-gate . --report-json relatorio.json
security-gate . --report-html relatorio_seguranca.html
security-gate . --sarif security_gate.sarif
security-gate . --ai-prompt              # texto para a IA, na tela
security-gate . --ai-prompt corrigir.txt # ... ou num arquivo
security-gate . --quiet                  # no terminal, só o resultado final
```

- **HTML**: página única com veredito, números, gráfico por gravidade,
  filtros (gravidade, scanner) e busca. Funciona offline e segue o tema
  claro/escuro do sistema. Exemplo pronto em
  [`exemplo_relatorio.html`](exemplo_relatorio.html).
- **SARIF**: o formato padrão da indústria. No **VS Code**, instale a extensão
  **SARIF Viewer** (Microsoft) e abra o arquivo: os problemas aparecem
  sublinhados no código. No **GitHub**, vão para a aba **Security** (veja
  [GitHub Actions](#github-actions)).
- **JSON**: para scripts. O campo `result` (`PASSED`/`FAILED`) vem sempre em
  inglês; `resultado` vem no idioma escolhido.
- **Texto para IA**: lista o que corrigir, com arquivo, linha e dica, pronto
  para colar no Claude Code ou em outro agente.

Todos podem ficar fixos no `security_gate.toml` (`report_html = "..."`,
`sarif = "..."` etc.).

## Integrações

### GitHub Actions

O gate é uma **GitHub Action**: uma linha no workflow do projeto.

```yaml
# .github/workflows/security-gate.yml
name: Security Gate
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # para enviar o SARIF à aba Security
jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: vitorricardinho-del/security-gate@v5
```

Ou deixe o gate criar esse arquivo: `security-gate . --init-ci` (não
sobrescreve nada que já exista). A cada push e pull request a Action:

1. instala o gate (da mesma versão da tag) e bandit, pip-audit, semgrep,
   gitleaks e osv-scanner;
2. roda o gate e mostra o resumo na página da execução;
3. guarda o relatório HTML/Markdown/SARIF para download;
4. envia o SARIF para a aba **Security**;
5. marca o check como ❌ se o gate reprovar.

`@v5` sempre aponta para a última versão 5.x: correções chegam sozinhas, sem
mudança que quebre. Para travar numa versão exata, use `@v5.20.0`; para o
máximo de segurança, o hash do commit (`@<sha>  # v5.20.0`).

| Entrada | Padrão | O que faz |
|---|---|---|
| `path` | `.` | pasta do projeto |
| `fail-on` | toml ou `HIGH CRITICAL` | severidades que reprovam (ex: `MEDIUM HIGH CRITICAL`) |
| `scanners` | todos | só estes (ex: `custom gitleaks`) |
| `args` | | opções extras do `security-gate` (ex: `--strict --no-taint`) |
| `lang` | toml ou `pt` | `en` para tudo em inglês |
| `install-scanners` | `true` | `false` usa só o que já estiver instalado |
| `upload-sarif` | `true` | envia o SARIF para a aba Security |
| `upload-report` | `true` | guarda os relatórios como artefato |
| `fail` | `true` | `false` não falha o step (veja o resultado na saída `result`) |
| `python-version` | `3.12` | Python usado para rodar o gate |

Saídas: `result` (`passed`, `failed` ou `error`), `exit-code`, `sarif`,
`report-html` e `report-md`. Exemplo:

```yaml
      - uses: vitorricardinho-del/security-gate@v5
        id: gate
        with:
          fail-on: MEDIUM HIGH CRITICAL
          args: --strict
      - if: always()
        run: echo "O gate deu ${{ steps.gate.outputs.result }}"
```

> A aba **Security** é grátis em repositório **público**. Em repositório
> **privado** ela precisa do GitHub Code Security (pago); sem ele, esse passo
> só mostra um aviso e todo o resto funciona normal.

Workflows antigos, criados por versões anteriores do `--init-ci` (que rodam
`python security_gate.py`), continuam funcionando.

### pre-commit

O gate roda sozinho antes de cada `git commit` (só nos arquivos alterados) e
bloqueia se reprovar. No seu projeto, crie o `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/vitorricardinho-del/security-gate
    rev: v5.20.0
    hooks:
      - id: security-gate
```

e rode `pip install pre-commit` e `pre-commit install` uma vez.

### Loop com IA ("faz e testa")

No Claude Code (ou outro agente), o ciclo fica:

1. o agente gera ou edita o código;
2. roda `security-gate . --changed --ai-prompt`;
3. se `exit 1`: lê o texto gerado, corrige os pontos e volta ao passo 2;
4. se `exit 0`: segue para o próximo passo (deploy, PR...).

## Supabase ao vivo

As regras SG023 a SG027 leem as migrações `.sql`. Mas o que vale é o banco de
verdade: uma policy criada pelo painel, ou uma migração que não foi aplicada,
não aparece no código. Com `--supabase-live` o gate entra no seu projeto
**como um visitante qualquer** (a chave anon, que já é pública) e vê o que
ele consegue ler:

```bash
# pega SUPABASE_URL e SUPABASE_ANON_KEY do ambiente ou do .env do projeto
# (também com NEXT_PUBLIC_ / VITE_ / EXPO_PUBLIC_ na frente)
security-gate . --supabase-live

# ou passando direto
security-gate . --supabase-live --supabase-url https://xxxx.supabase.co --supabase-key eyJ...
```

| Regra | Gravidade | O que pega |
|---|---|---|
| SG051 | HIGH | o visitante **lê linhas** de uma tabela. Vira **CRITICAL** se aparecem colunas sensíveis (email, senha, token, cpf, telefone, endereço...) |
| SG052 | MEDIUM | o visitante **lista os arquivos** de um bucket do Storage |

- **Só leitura.** Faz `GET` nas tabelas e lista os buckets. Nunca grava,
  altera ou apaga. Do que volta, usa só o **nome das colunas** e a
  **contagem**: nenhum valor das linhas aparece no relatório.
- **Quais tabelas:** as que o próprio Supabase lista para a chave anon, mais
  as que o projeto cita (`.from('x')`, `.table('x')`, `create table` nas
  migrações) e os buckets (`storage.from('x')`).
- **Chave secreta é recusada:** a `service_role` (ou `sb_secret_...`) passa
  por cima do RLS e o teste não valeria nada.
- **Chave errada vira erro**, não "PASSOU": sem isso, tudo pareceria
  bloqueado.
- **Tabela pública de propósito** (ex: `posts` de um blog)? Declare no
  `security_gate.toml`:

```toml
[supabase]
public_tables = ["posts"]
public_buckets = ["avatars"]
```

Sem `--supabase-live` o gate **não acessa a rede**.

## Configuração (`security_gate.toml`)

Criado com `--init-config` (o arquivo gerado tem um comentário explicando cada
opção). Fica na raiz do projeto e é lido automaticamente. Opções da linha de
comando sempre ganham do arquivo; `--no-config` ignora o arquivo e
`--config ARQUIVO` usa outro.

```toml
[gate]
# lang = "en"
fail_on = ["HIGH", "CRITICAL"]
# scanners = ["custom", "bandit", "osv-scanner", "gitleaks"]
exclude = true              # true = lista padrão (venv, node_modules, ...) ou ["venv", "dados"]

report_md = ""
report_json = ""
report_html = ""            # ex: "relatorio_seguranca.html"
sarif = ""                  # ex: "security_gate.sarif"
ai_prompt = ""
quiet = false

group = true                # junta o mesmo problema de scanners diferentes
gitignore = true            # pula o que o .gitignore ignora
exclude_examples = true     # examples/, demo/, tutorial/ só avisam (LOW)
semgrep_taint = true        # regras de fluxo de dado no semgrep
exploit_intel = true        # CISA KEV e EPSS nas dependências (consulta a internet)
epss_threshold = 0.1        # EPSS a partir do qual a dependência vira HIGH
timeout = 300               # segundos por scanner
# jobs = 4                  # scanners ao mesmo tempo
strict = false              # scanner com erro REPROVA
# baseline = "security_gate_baseline.json"

ignore = []                 # ex: ["SG015:app.py until=2027-03-01 owner=vitor"]

[custom]
disable = []                # ex: ["SG006"]

[supabase]
# url = "https://xxxx.supabase.co"
public_tables = []
public_buckets = []
```

No Python 3.10, o leitor de TOML (`tomli`) é instalado junto com o gate. Do
3.11 em diante ele já vem no Python.

## Idioma

Português é o padrão. Para inglês:

```bash
security-gate . --lang en                  # tudo em inglês
SECURITY_GATE_LANG=en security-gate .      # pela variável de ambiente
security-gate . --init-config --lang en    # security_gate.toml em inglês (lang = "en")
security-gate . --init-ci --lang en        # workflow do GitHub em inglês
```

Fica em inglês: o terminal, o Markdown, o HTML, o SARIF, o texto para a IA, a
mensagem e a dica de cada regra, os avisos e o `--help`. Ordem de prioridade:
`--lang` > `SECURITY_GATE_LANG` > `lang` no toml > português. As mensagens dos
scanners externos já vêm em inglês deles. O `--self-test` continua em
português.

## Referência da linha de comando

`security-gate [PASTA] [opções]` (padrão: pasta atual). Lista completa com
`security-gate --help`.

| Opção | O que faz |
|---|---|
| **Política** | |
| `--fail-on SEV...` | severidades que reprovam (padrão: `HIGH CRITICAL`) |
| `--strict` | reprova se algum scanner der erro ou estourar o tempo |
| **O que analisar** | |
| `--only SCANNER...` | roda só esses scanners (aceita `--only semgrep,bandit`) |
| `--exclude [PASTA...]` | pastas a ignorar; sozinho usa a lista padrão |
| `--changed [REF]` | só arquivos alterados no git (padrão: desde o último commit) |
| `--no-gitignore` | analisa também o que o `.gitignore` ignora |
| `--no-exclude-examples` | trata `examples/`, `demo/`... como produção |
| `--no-taint` | o semgrep não roda as regras de fluxo de dado |
| `--no-exploit-intel` | não consulta CISA KEV nem EPSS para as dependências |
| `--epss-threshold N` | EPSS (0 a 1) a partir do qual a dependência vira HIGH (padrão: `0.1`) |
| **Exceções e baseline** | |
| `--ignore REGRA[:arquivo[:linha]]...` | exceções |
| `--baseline ARQ` | usa esse baseline |
| `--baseline-create [ARQ]` | registra os problemas atuais como já existentes |
| `--no-baseline` | ignora o baseline |
| **Saída** | |
| `--report-md` / `--report-json` / `--report-html ARQ` | salva relatório |
| `--sarif ARQ` | salva em SARIF |
| `--ai-prompt [ARQ]` | texto para a IA corrigir (sem arquivo: na tela) |
| `--quiet` | só o resultado final |
| `--no-group` | não junta achados de scanners diferentes |
| `--lang pt\|en` | idioma |
| **Execução** | |
| `--timeout SEG` | tempo máximo por scanner (padrão: 300) |
| `--jobs N` | scanners ao mesmo tempo |
| **Configuração e setup** | |
| `--config ARQ` / `--no-config` | outro arquivo de configuração / nenhum |
| `--init-config` | cria o `security_gate.toml` |
| `--init-ci` | cria o workflow do GitHub Actions |
| **Supabase** | |
| `--supabase-live` | testa o RLS no banco de verdade (só leitura) |
| `--supabase-url URL` / `--supabase-key CHAVE` | projeto e chave anon |
| **Utilitários** | |
| `--list-rules` | lista as regras próprias |
| `--export-semgrep-rules ARQ` | salva as regras de fluxo de dado em `.yaml` |
| `--self-test` | testa a lógica do gate sem precisar dos scanners |
| `--version` | mostra a versão |

## Qualidade medida

O gate foi medido em 8 apps reais do GitHub: 5 vulneráveis de propósito
(NodeGoat, pygoat, DVGA, dvpwa, Vulnerable-Flask-App) e 3 bem feitos (Flask,
microblog, API Express).

| Medida | v5.12 | v5.13 |
|---|---|---|
| Falhas conhecidas encontradas (recall) | 57% | **75%** |
| Achados que reprovam e são problema real (precisão) | 67% | **98%** |
| Alarmes falsos reprovando apps limpos | 21 | **0** |

Metodologia, gabarito e limites conhecidos (fluxo entre funções, ReDoS,
GraphQL) em [docs/benchmark.md](docs/benchmark.md).

## Desenvolvimento

```bash
pip install ".[dev]"      # dentro desta pasta: o gate + pytest, ruff e pyyaml
pytest                    # 100+ testes
ruff check .              # qualidade de código
python security_gate.py --self-test
```

O CI ([tests.yml](.github/workflows/tests.yml)) roda tudo isso no Linux e no
Windows, com Python 3.10 e 3.13, roda as regras de fluxo no semgrep de verdade
e passa o próprio gate no repositório. O
[publish.yml](.github/workflows/publish.yml) publica no PyPI a cada Release do
GitHub, sem guardar senha nem token (Trusted Publishing).

```
security_gate.py        o gate inteiro (um arquivo só, roda sozinho)
pyproject.toml          instalação com pip, testes e lint
tests/                  suíte de testes (pytest)
docs/benchmark.md       benchmark em apps reais
CHANGELOG.md            histórico de versões
SECURITY.md             como reportar vulnerabilidades no gate
.pre-commit-hooks.yaml  integração com pre-commit
exemplo_relatorio.html  exemplo do relatório HTML
```

> **Por que um arquivo só?** Porque o `--init-ci` e o CI copiam e rodam o
> `security_gate.py` direto, sem instalar nada. Dividir em vários arquivos
> quebraria isso.

O que mudou em cada versão está no [CHANGELOG.md](CHANGELOG.md).

## Segurança

Achou uma vulnerabilidade **no próprio Security Gate**? Não abra issue
pública: reporte em particular, como explicado no [SECURITY.md](SECURITY.md).
Falso negativo (o gate não pegou algo) ou alarme falso: abra uma
[issue](https://github.com/vitorricardinho-del/security-gate/issues) normal.

## Licença

[MIT](LICENSE).
