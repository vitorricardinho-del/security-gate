# Security Gate 🔒

[![testes](https://github.com/vitorricardinho-del/security-gate/actions/workflows/tests.yml/badge.svg)](https://github.com/vitorricardinho-del/security-gate/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/security-gate)](https://pypi.org/project/security-gate/)

Portão de segurança para código. Roda várias ferramentas de teste de
segurança sobre um projeto, junta os resultados e decide: **PASSOU** ou
**REPROVOU**.

Fluxo: `código → escanear → decidir (política) → PASS / FAIL (+ relatório)`

Se reprovar, ele lista o que corrigir e termina com **exit code 1** (ótimo pra
parar um pipeline ou um loop de correção com IA). Se passar, sai com **0**.

> É uma triagem forte de segurança — pega falhas conhecidas. Não é uma garantia
> absoluta; continue revisando o que importa.

> **English:** Security Gate runs several security scanners on a project,
> merges the results and decides **PASSED** or **FAILED** (exit code 1 on
> failure). Use `--lang en` (or `SECURITY_GATE_LANG=en`, or `lang = "en"` in
> `security_gate.toml`) for English messages, reports and hints:
> `pip install "security-gate[scanners]"` then `security-gate . --lang en`.

## Instalação rápida

```bash
pip install security-gate              # só o gate (regras próprias)
pip install "security-gate[scanners]"  # + bandit, pip-audit e semgrep
```

Depois, em qualquer projeto:

```bash
security-gate .
```

**Recomendado:** instale num ambiente separado, para os scanners não trocarem
versões de pacotes que outros programas seus usam. O jeito mais simples é o
`pipx`, que cria esse ambiente sozinho e deixa o comando disponível em
qualquer pasta:

```bash
pip install pipx
pipx install "security-gate[scanners]"
```

O gitleaks e o osv-scanner não vêm pelo pip: veja a seção 1.

---

## 1. Instalar os scanners

O gate usa estas ferramentas open-source. Instale as que quiser — ele detecta
sozinho o que existe e pula o resto.

```bash
# Atalho: instala o gate + bandit, pip-audit e semgrep de uma vez
pip install ".[scanners]"

# Python (code + dependências)
pip install bandit pip-audit

# Multi-linguagem (regras de segurança)
pip install semgrep

# Segredos vazados (API keys, tokens) — binário próprio
# Windows: baixe em https://github.com/gitleaks/gitleaks/releases
# Linux/Mac: brew install gitleaks  (ou baixe o binário)

# Dependências Python + JavaScript — binário próprio
# Windows: baixe o .exe em https://github.com/google/osv-scanner/releases
#          renomeie para osv-scanner.exe e coloque numa pasta do PATH
```

| Scanner       | O que faz                                          | Precisa instalar? |
|---------------|----------------------------------------------------|-------------------|
| `custom`      | Regras próprias para Flask/Supabase (ver seção 6)  | **Não** (embutido) |
| `bandit`      | Falhas no código Python                            | Sim |
| `semgrep`     | Regras de segurança multi-linguagem                | Sim |
| `pip-audit`   | Dependências Python com vulnerabilidade            | Sim |
| `osv-scanner` | Dependências Python **e** JavaScript (base do Google) | Sim |
| `gitleaks`    | Segredos vazados (API keys, senhas, tokens)        | Sim |

> `pip-audit` e `osv-scanner` costumam apontar a mesma vulnerabilidade de
> biblioteca Python (com ids diferentes, ex: `PYSEC-...` e `GHSA-...`). Desde a
> v5.3 o gate reconhece isso pela CVE e mostra um item só.

## 2. Rodar

```bash
# escaneia a pasta atual
python security_gate.py .

# escaneia um projeto específico
python security_gate.py /caminho/do/projeto

# só alguns scanners
python security_gate.py . --only bandit gitleaks

# política mais rígida (reprova até MEDIUM)
python security_gate.py . --fail-on MEDIUM HIGH CRITICAL

# testar a lógica sem precisar instalar nada
python security_gate.py --self-test
```

### Novidades da v2 (opcionais — sem elas funciona igual à v1)

```bash
# ignorar pastas de ruído (venv, node_modules, .git, __pycache__...)
python security_gate.py . --exclude

# ou escolher as pastas
python security_gate.py . --exclude venv dados_teste

# salvar relatório
python security_gate.py . --report-json relatorio.json --report-md relatorio.md

# gerar texto pronto pra colar na IA corrigir
python security_gate.py . --ai-prompt              # mostra na tela
python security_gate.py . --ai-prompt corrigir.txt # salva em arquivo

# mostrar só o resultado final
python security_gate.py . --quiet

# combo recomendado pra projeto Flask
python security_gate.py . --exclude --report-md relatorio.md --ai-prompt corrigir.txt
```

Também na v2: achados repetidos são removidos, cada achado mostra o id da
regra (ex: `B105`, `generic-api-key`) e o terminal do Windows não quebra mais
com os símbolos ✔/✘. A v1 ficou guardada em `security_gate_v1_backup.py`.

### Novidades da v3

```bash
# criar o arquivo de configuração do projeto (uma vez por projeto)
python security_gate.py . --init-config

# depois é só rodar — ele lê o security_gate.toml sozinho
python security_gate.py .

# ver as regras próprias
python security_gate.py --list-rules

# marcar um falso alarme (sem mexer no .toml)
python security_gate.py . --ignore SG015:app.py

# rodar ignorando o security_gate.toml
python security_gate.py . --no-config
```

A v2 ficou guardada em `security_gate_v2_backup.py`.

### Novidades da v4 (opcionais — sem usar, funciona igual à v3)

**Baseline: só problema NOVO reprova.** Para projetos que já existem:

```bash
# 1x: registra os problemas que já existem hoje
python security_gate.py . --baseline-create

# daqui pra frente: os antigos não reprovam, só os novos
python security_gate.py .
```

Cria o arquivo `security_gate_baseline.json` na raiz do projeto (ele é usado
sozinho, se existir). O gate reconhece o problema antigo mesmo que a linha
mude de lugar, e avisa quando você corrige algum deles. Use `--no-baseline`
para ver tudo de novo.

> Crie o baseline **depois** de instalar os scanners que vai usar. Se instalar
> um scanner novo depois, os achados dele vão contar como "novos" — rode
> `--baseline-create` de novo.

**Ignorar direto no código** (falso alarme), na própria linha ou na de cima:

```python
app.secret_key = "teste"  # gate: ignore SG002 (só no ambiente de teste)

# gate: ignore SG001 -- servidor só roda local
app.run(debug=True)
```

Sem regra (`# gate: ignore`) ignora qualquer achado da linha. Funciona com
`#`, `//` e `<!-- -->`. Sempre escreva o motivo.

**Só o que mudou** (precisa ser um repositório git):

```bash
python security_gate.py . --changed        # mudanças desde o último commit
python security_gate.py . --changed main   # tudo que difere da branch main
```

Analisa só arquivos alterados e novos. Os scanners de dependência
(pip-audit, osv-scanner) só rodam se `requirements.txt`, `package.json` etc.
mudaram. Ideal para o loop do Claude Code.

**Paralelo, tempo limite e modo estrito:**

```bash
python security_gate.py . --timeout 120   # corta scanner que passar de 120s
python security_gate.py . --jobs 1        # um scanner por vez
python security_gate.py . --strict        # scanner com erro/travado REPROVA
```

Por padrão os scanners rodam todos ao mesmo tempo, com limite de 300s cada.
Sem `--strict`, um scanner que falha só aparece como aviso.

A v3 ficou guardada em `security_gate_v3_backup.py`.

### Novidades da v5 (opcionais)

**Relatório HTML**: página única com veredito, números, gráfico por
gravidade, filtros (gravidade, scanner) e busca. Funciona offline e segue o
tema claro/escuro do sistema.

```bash
python security_gate.py . --report-html relatorio_seguranca.html
```

Abra o arquivo no navegador. Há um exemplo pronto em `exemplo_relatorio.html`.

**SARIF**: o formato padrão da indústria para resultados de segurança.

```bash
python security_gate.py . --sarif security_gate.sarif
```

- **No VS Code:** instale a extensão **SARIF Viewer** (da Microsoft) e abra o
  arquivo `.sarif`. Os problemas aparecem na lista e sublinhados no código.
- **No GitHub:** o workflow abaixo envia o SARIF para a aba **Security**.

**GitHub Actions**: o gate roda sozinho a cada push e pull request.

```bash
python security_gate.py . --init-ci
```

Cria `.github/workflows/security-gate.yml` e copia o `security_gate.py`
para o projeto (se ainda não estiver lá). Não sobrescreve nada que já exista.
Depois é só fazer commit e push. A cada execução o GitHub:

1. instala bandit, pip-audit, semgrep, gitleaks e osv-scanner;
2. roda o gate e mostra o resumo na página da execução;
3. guarda o relatório HTML/Markdown/SARIF para download;
4. envia o SARIF para a aba Security;
5. marca o check como ❌ se o gate reprovar.

> A aba **Security** do GitHub é grátis em repositório **público**. Em
> repositório **privado** ela precisa do GitHub Code Security (pago); sem ele,
> esse passo só mostra um aviso e todo o resto funciona normal.

No `security_gate.toml` também dá para deixar fixo:
`report_html = "relatorio_seguranca.html"` e `sarif = "security_gate.sarif"`.

### Novidades da v5.1: projeto profissional

**Instalar como comando** (opcional: o arquivo único continua funcionando
com `python security_gate.py`):

```bash
# dentro desta pasta (analice de seguranca)
pip install .

# daí em diante, em QUALQUER pasta:
security-gate . --exclude
security-gate --version

# instalar junto os scanners que existem no pip (bandit, pip-audit, semgrep)
pip install ".[scanners]"
```

Para desinstalar: `pip uninstall security-gate`.

**Testes automáticos** (para quem for mexer no próprio gate):

```bash
pip install ".[dev]"
pytest            # 100+ testes
ruff check .      # qualidade de código
```

O auto-teste rápido continua existindo: `python security_gate.py --self-test`.

**pre-commit** (o gate roda sozinho antes de cada `git commit`): depois que
esta pasta estiver publicada no GitHub, num projeto seu crie o arquivo
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/vitorricardinho-del/security-gate
    rev: v5.9.0
    hooks:
      - id: security-gate
```

e rode `pip install pre-commit` e `pre-commit install` uma vez.

**Estrutura do projeto:**

```
security_gate.py        o gate inteiro (um arquivo só, roda sozinho)
pyproject.toml          instalação com pip, testes e lint
tests/                  suíte de testes (pytest)
README.md               este guia
CHANGELOG.md            histórico de versões
LICENSE                 licença MIT
.gitignore              o que não vai pro git
.pre-commit-hooks.yaml  integração com pre-commit
exemplo_relatorio.html  exemplo do relatório HTML
security_gate_v*_backup.py  versões anteriores (ficam fora do git e do pacote)
```

> Por que um arquivo só? Porque o `--init-ci` e o CI copiam e rodam o
> `security_gate.py` direto, sem instalar nada. Dividir em vários arquivos
> quebraria isso.

### Novidades da v5.2

**Achados repetidos entre scanners viram um só.** Quando o gate, o bandit e o
semgrep apontam o mesmo problema na mesma linha (ex: a mesma SQL injection),
o relatório mostra um item só, com a maior gravidade e a linha
`também apontado por: bandit B608, semgrep formatted-sql-query`.

```bash
python security_gate.py . --no-group   # ver cada scanner separado, como antes
```

Ou `group = false` no `security_gate.toml`. O SARIF continua com um resultado
por scanner, e baseline e exceções continuam valendo por scanner.

**5 regras próprias novas** (SG016 a SG020): command injection, `eval`/`exec`,
desserialização insegura, JWT sem verificação e open redirect. Veja a tabela
na seção 6.

### Novidades da v5.3

**Dependências sem repetição.** O pip-audit e o osv-scanner chamam a mesma
falha por nomes diferentes (`PYSEC-2019-179`, `GHSA-5wv5-...`). Agora o gate
junta o que tem o mesmo id ou CVE no mesmo pacote. No projeto de exemplo
(flask, requests e jinja2 antigos), as 15 vulnerabilidades apontadas pelos dois
scanners aparecem 15 vezes, e não 30.

**Duas regras novas para Flask:** SG021 (caminho de arquivo vindo do usuário,
path traversal) e SG022 (upload salvo sem `secure_filename`).

**Menos falso alarme:** o SG018 não acusa mais `yaml.load` em arquivos que
usam `ruamel.yaml` (que é seguro por padrão).

### Novidades da v5.4

**RLS do Supabase nas migrações `.sql`.** O gate agora lê os arquivos `.sql`
e acusa o erro número 1 em projetos Supabase: tabela criada sem
`enable row level security` (com a chave anon, qualquer pessoa lê e altera os
dados dela). O `enable` pode estar em outra migração: o gate olha todas juntas.
Também pega RLS desligado, policy aberta (`using (true)`), função
`security definer` sem `search_path` e `grant` de escrita para `anon`
(regras SG023 a SG027). Se você ligou o RLS pelo painel, marque a linha com
`-- gate: ignore SG023`.

**Respeita o `.gitignore`.** Arquivos que o git ignora (backups, `.env`, dados
locais) não vão para o GitHub, então não reprovam mais. O relatório mostra
quantos achados ficaram de fora. Para incluir de novo:

```bash
python security_gate.py . --no-gitignore
```

Ou `gitignore = false` no `security_gate.toml`.

**Menos falso alarme:** o SG010 não acusa mais `{{ dados | tojson | safe }}`
(o `tojson` já protege contra XSS), e o aviso de `host='0.0.0.0'` do bandit e
do semgrep vira um item só.

### Novidades da v5.5

Testada com os **6 scanners de verdade** (incluindo gitleaks 8.30 e
osv-scanner 2.7) num app Flask + Supabase real.

**Scanner com erro não vira mais "0 achados".** Antes, se o pip-audit (ou
outro) quebrasse, o gate mostrava "0 achados" e podia dar PASSOU sem ter
auditado nada. Agora ele aparece em "Com erro", com o motivo, e o resultado
avisa que ficou **incompleto**. Com `--strict`, isso reprova.

Exemplo real: o pip-audit não consegue auditar um `requirements.txt` com
versões que não instalam juntas. O gate agora explica isso e lembra que o
osv-scanner audita sem precisar instalar.

**Dependências mais claras:**
- aponta a **linha** do pacote no `requirements.txt` / `package.json`;
- diz se a dependência é **indireta** (vem de outro pacote);
- diz **para qual versão atualizar** (calculado pela base OSV);
- **resumo por pacote** no fim do relatório, por exemplo:

```
Dependências vulneráveis (resumo):
  • pillow 10.2.0: 52 falha(s), pior CRITICAL → atualize para 13.0.0 ou mais nova
  • flask-cors 4.0.0: 5 falha(s), pior HIGH → atualize para 6.0.0 ou mais nova
```

O gitleaks agora roda com `--redact` (o segredo nunca é gravado em disco
pelo gate).

### Novidades da v5.6

Três regras de Flask que olham **o projeto todo**: a proteção pode estar em
outro arquivo, e o gate procura em todos (até no modo `--changed`).

| Regra | O que pega |
|---|---|
| SG028 | rotas POST/PUT/DELETE com login por sessão (cookie) e **sem proteção CSRF**: outro site consegue fazer o navegador do usuário logado enviar ações. Vale como proteção: `CSRFProtect`, `FlaskForm` ou `SESSION_COOKIE_SAMESITE = 'Lax'`/`'Strict'`. APIs que usam token, e não sessão, não são acusadas. |
| SG029 | rota de **login sem limite de tentativas** (permite testar senhas sem parar). Vale `flask-limiter` no projeto ou um contador próprio de tentativas dentro da rota. |
| SG030 | app sem **cabeçalhos de segurança** (CSP / `X-Frame-Options`). É `LOW`: avisa, mas não reprova. Vale `flask-talisman`, `after_request` ou `<meta>` de CSP no template. |

Arquivos de teste (`tests/`, `test_*.py`) não entram nessas regras.

### Novidades da v5.14: menos alarme falso

**Código de exemplo só avisa.** Achados em `examples/`, `samples/`, `demo/`,
`tutorial/` (e no singular/plural) viram `LOW`, como em arquivo de teste:
esse código não é o app que vai para produção. Segredo vazado continua grave.
Para tratar essas pastas como produção:

```bash
security-gate . --no-exclude-examples
```

Ou `exclude_examples = false` no `security_gate.toml`.

Também: o SG033 não acusa mais `innerHTML` com texto fixo que tem
`{{ url_for(...) }}` do Jinja dentro ou que quebra em duas linhas, e o hash
bcrypt em comentário (semgrep) deixou de ser achado. O SG010 só acusa `|safe`
dentro de `{{ ... }}` / `{% ... %}` (antes acusava o próprio relatório HTML).

**pip-audit só audita o projeto.** Sem `requirements.txt`, ele auditava o
Python que roda o gate e reprovava por pacotes que não eram do app. Agora usa
o `pyproject.toml` (com `[project]`) ou pula com aviso.

### Novidades da v5.13: medido em apps reais

Rodei o gate em 8 apps do GitHub: 5 vulneráveis de propósito (NodeGoat,
pygoat, DVGA, dvpwa, Vulnerable-Flask-App) e 3 bem feitos (Flask, microblog,
API Express). Com isso corrigi os alarmes falsos e acrescentei as regras que
faltavam:

| Medida | v5.12 | v5.13 |
|---|---|---|
| Falhas conhecidas encontradas | 57% | **75%** |
| Achados que reprovam e são problema real | 67% | **98%** |
| Alarmes falsos reprovando apps limpos | 21 | **0** |

Regras novas: **SG053** (`$where` do Mongo com texto), **SG054** (`autoescape`
desligado) e **SG055** (segredo de sessão/JWT fixo em JS). Detalhes e limites
conhecidos em [docs/benchmark.md](docs/benchmark.md).

### Novidades da v5.12: mensagens em inglês (`--lang en`)

```bash
security-gate . --lang en                  # tudo em inglês
SECURITY_GATE_LANG=en security-gate .      # pela variável de ambiente
security-gate . --init-config --lang en    # security_gate.toml em inglês (lang = "en")
security-gate . --init-ci --lang en        # workflow do GitHub em inglês
```

Fica em inglês: o relatório no terminal, o Markdown, o HTML, o SARIF, o
texto para a IA, a mensagem e a dica de **cada regra**, os avisos e o
`--help`. O português continua o padrão, e a saída em português não mudou.

- Ordem: `--lang` > `SECURITY_GATE_LANG` > `lang` no toml > português.
- O baseline não depende do idioma: o criado em português vale rodando
  em inglês.
- No JSON, o campo novo `result` (`PASSED`/`FAILED`) vem sempre em inglês.
  O `resultado` continua igual.
- As mensagens dos scanners externos (bandit, semgrep, pip-audit...) já vêm
  em inglês deles.

### Novidades da v5.11: RLS do Supabase ao vivo

As regras SG023–SG027 leem as migrações `.sql`. Mas o que vale é o banco
de verdade: uma policy criada pelo painel, ou uma migração que não foi
aplicada, não aparece no código. Com `--supabase-live` o gate entra no seu
projeto **como um visitante qualquer** (a chave anon, que já é pública) e
vê o que ele consegue ler:

```bash
# pega SUPABASE_URL e SUPABASE_ANON_KEY do .env do projeto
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
- **Quais tabelas:** as que o próprio Supabase lista para a chave anon,
  mais as que o projeto cita (`.from('x')`, `.table('x')`,
  `create table` nas migrações) e os buckets (`storage.from('x')`).
- **Chave secreta é recusada:** a `service_role` (ou `sb_secret_...`)
  passa por cima do RLS e o teste não valeria nada.
- **Chave errada vira erro**, não "PASSOU": sem isso, tudo pareceria
  bloqueado.
- Tabela pública de propósito (ex: `posts` de um blog)? No
  `security_gate.toml`:

```toml
[supabase]
public_tables = ["posts"]
public_buckets = ["avatars"]
```

Sem `--supabase-live` o gate não acessa a rede.

### Novidades da v5.10: fluxo de dado (taint) no semgrep

As regras próprias leem linha por linha. Agora o gate também passa ao
semgrep **17 regras de fluxo de dado**: elas seguem o que vem da requisição
(`request.args`, `request.form`, `req.query`, `req.body`, parâmetro da rota...)
por variáveis e concatenações até um ponto perigoso. Assim pega casos como:

```python
nome = request.args.get("nome")
sql = "SELECT * FROM users WHERE nome = '" + nome + "'"   # linha 2
cur.execute(sql)                                          # <- apontado aqui
```

e não aponta o que foi limpo no caminho (`int(...)`, `secure_filename(...)`,
`path.basename(...)`, `url_for(...)`, `String(...)`...) nem consultas com
parâmetro.

| Regra | Gravidade | Para onde o dado vai |
|---|---|---|
| `sg-taint-py-sqli` / `sg-taint-js-sqli` | HIGH | consulta SQL montada como texto (`execute`, `raw`, `text`, `db.query`, `$queryRawUnsafe`...) |
| `sg-taint-py-cmdi` / `sg-taint-js-cmdi` | HIGH | shell (`os.system`, `shell=True`, `child_process.exec`) |
| `sg-taint-py-ssti` | HIGH | `render_template_string` / `jinja2.Template` |
| `sg-taint-py-path` / `sg-taint-js-path` | HIGH | caminho de arquivo (`open`, `send_file`, `fs.readFile`, `res.sendFile`) |
| `sg-taint-py-eval` / `sg-taint-js-eval` | HIGH | `eval`, `exec`, `new Function`, `vm.run*` |
| `sg-taint-py-deserial` | HIGH | `pickle.loads`, `yaml.load` sem `SafeLoader` |
| `sg-taint-py-ssrf` / `sg-taint-js-ssrf` | MEDIUM | URL que o servidor acessa (`requests`, `httpx`, `fetch`, `axios`) |
| `sg-taint-py-redirect` / `sg-taint-js-redirect` | MEDIUM | `redirect(...)` / `res.redirect(...)` |
| `sg-taint-js-xss` | MEDIUM | `res.send(...)` com HTML montado com o dado |
| `sg-taint-js-nosqli` | MEDIUM | filtro do Mongo/Mongoose (`User.findOne({ senha: req.body.senha })`) |
| `sg-taint-js-postgrest` | MEDIUM | texto do `.or()` / `.filter()` do Supabase |

```bash
security-gate . --list-rules                         # mostra todas
security-gate . --no-taint                           # roda o semgrep sem elas
security-gate --export-semgrep-rules regras.yaml     # para usar no semgrep direto
```

No `security_gate.toml`: `semgrep_taint = false` desliga. Só funcionam com o
semgrep instalado. O fluxo é seguido dentro de cada função (a versão grátis
do semgrep não segue de uma função para outra). Cada regra tem exemplos
de "deve apontar" e "não pode apontar" em `tests/fixtures/taint/`, que o
GitHub Actions confere com o semgrep de verdade a cada push.

### Novidades da v5.9: Docker e GitHub Actions

**Nove regras novas para a infraestrutura do projeto.** Lê `Dockerfile`
(também `Dockerfile.prod`, `*.dockerfile`, `Containerfile`),
`docker-compose*.yml` / `compose*.yaml` e `.github/workflows/*.yml`:

| Regra | Gravidade | O que pega |
|---|---|---|
| SG042 | MEDIUM | **container como root**: Dockerfile sem `USER` (ou com `USER root`) no último estágio |
| SG043 | HIGH | **segredo fixo** em `ENV`/`ARG` do Dockerfile (fica gravado na imagem). No docker-compose, senha fixa vira MEDIUM; `${VARIAVEL}` não conta. |
| SG044 | MEDIUM | `curl ... \| sh` (baixa e executa script sem conferir) no Dockerfile ou no workflow |
| SG045 | LOW | imagem base sem versão (`FROM python` ou `:latest`) |
| SG046 | HIGH | compose com `privileged: true`, `docker.sock`, `network_mode: host`, `pid: host` ou `SYS_ADMIN` |
| SG047 | HIGH | `pull_request_target` + checkout do código da PR (o código de qualquer um roda com os segredos do repositório) |
| SG048 | HIGH | **injeção de comando no Actions**: `${{ github.event.issue.title }}`, `github.head_ref` etc. dentro de `run:` ou `script:` |
| SG049 | MEDIUM | action de terceiro presa por etiqueta (`@v3`) e não pelo hash do commit. `actions/*` e `github/*` não contam. |
| SG050 | MEDIUM | `permissions: write-all` |

Testado em projetos reais: pegou um container rodando como root e
actions de terceiros sem hash, sem alarme falso.

### Novidades da v5.8: front-end

**Nove regras novas para JavaScript, TypeScript, React, Vue, Svelte e
Angular** (também olham o `<script>` dentro dos templates `.html`):

| Regra | Gravidade | O que pega |
|---|---|---|
| SG033 | MEDIUM | **XSS**: dado dinâmico em `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `$(...).html(x)`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `bypassSecurityTrustHtml`. Texto fixo (`el.innerHTML = ''`) e `DOMPurify.sanitize(...)` não contam. |
| SG034 | HIGH | `eval(...)`, `new Function(...)`, `setTimeout('texto')` |
| SG035 | MEDIUM | token, JWT ou senha guardado no `localStorage` / `sessionStorage` |
| SG036 | MEDIUM | `addEventListener('message', ...)` que não confere `event.origin` (Web Worker não conta) |
| SG037 | MEDIUM | `postMessage(dados, '*')` |
| SG038 | MEDIUM | `<script src="https://cdn...">` **sem `integrity`** (SRI). Ignora serviços que não aceitam SRI (Google Analytics, Stripe, reCAPTCHA...) e scripts dentro de `<!-- -->`. |
| SG039 | MEDIUM | open redirect no navegador: `location.href = ...get('next')`, `router.push(query.returnTo)` |
| SG040 | LOW | `fetch('http://...')`, `axios`, `WebSocket('ws://...')` sem criptografia (localhost não conta) |
| SG041 | LOW | source maps públicos: `productionBrowserSourceMaps: true` (Next) ou `sourcemap: true` (Vite) |

**Menos ruído:**
- arquivos `.min.js` só são lidos para procurar **segredo vazado**;
- as pastas de build `.next`, `.nuxt`, `.svelte-kit`, `.output`, `.vercel`,
  `.turbo` e `coverage` são ignoradas como `node_modules`;
- agora também lê `.cjs`, `.svelte` e `.astro`.

### Novidades da v5.7

**Duas regras novas para Supabase / front-end:**

| Regra | O que pega |
|---|---|
| SG031 | bucket do Storage **público**: `insert into storage.buckets (..., public) values (..., true)`, `update storage.buckets set public = true`, `createBucket(..., { public: true })` ou `create_bucket(..., {"public": True})` |
| SG032 | **chave secreta em variável pública**: `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_` com `SERVICE_ROLE`, `SECRET`, `PRIVATE` ou `PASSWORD` no nome. O build coloca o valor no JavaScript que vai para o navegador. Lê os arquivos `.env*`, mesmo os que estão no `.gitignore`. |

**Muito menos falso alarme.** Testado no código de 80+ bibliotecas
conhecidas (pip, bandit, semgrep, peewee...): os alarmes que reprovariam
caíram de **82 para 16**. O que mudou:
- em Python, **docstrings e comentários no fim da linha** não contam mais;
- **arquivos de teste** (`tests/`, `test_*.py`, `*.spec.ts`...) só avisam
  (LOW), sem reprovar;
- o SG011 não confunde mais palavras como `asterisk-linking-...` com uma
  chave `sk-...`;
- o SG009 não acusa mais `self._verify = False` nem `def f(verify=False)`.

Regras de **segredo vazado** (chave de API, chave do Supabase, `SECRET_KEY`)
continuam olhando comentários, docstrings e arquivos de teste: uma chave num
comentário vazou do mesmo jeito.

**Pronto para o PyPI.** O pacote passa no `twine check`, e o workflow
`publish.yml` publica sozinho a cada Release no GitHub, sem guardar senha
nem token (Trusted Publishing).

## 3. A política (o "portão" de verdade)

É a regra que decide. Por padrão: **reprova se achar `HIGH` ou `CRITICAL`**,
e apenas avisa para `MEDIUM` / `LOW`. Mude com `--fail-on`.

Severidades: `INFO < LOW < MEDIUM < HIGH < CRITICAL`

## 4. Exit codes (pra usar em pipeline/loop)

| Código | Significado                         |
|--------|-------------------------------------|
| `0`    | PASSOU                              |
| `1`    | REPROVOU (achou algo que a política barra) |
| `2`    | Erro de uso (caminho/severidade inválida)  |
| `3`    | Nenhum scanner rodou (instale ao menos um) |

## 5. Loop com IA (a ideia do "faz e testa")

No Claude Code (ou outro agente), o ciclo fica:

1. Agente gera/edita o código
2. Roda `python security_gate.py .`
3. Se `exit 1` → pega o relatório → corrige os pontos → volta ao passo 2
4. `exit 0` → segue pro próximo passo (deploy, PR, etc.)

## 6. Regras próprias (scanner `custom`)

Feitas para erros comuns em projetos Flask + Supabase. Cada achado vem com
uma dica de como corrigir. Ignoram sempre `venv`, `node_modules`, `.git` etc.,
linhas comentadas e o próprio `security_gate.py`.

| Regra | Gravidade | O que pega |
|-------|-----------|------------|
| SG001 | HIGH | `debug=True` no Flask |
| SG002 | HIGH | `SECRET_KEY` fixa no código |
| SG003 | HIGH | chave do Supabase escrita no código Python |
| SG004 | HIGH | SQL montado com f-string/concatenação |
| SG005 | HIGH | `render_template_string` com texto montado (SSTI) |
| SG006 | MEDIUM | uso de `render_template_string` (confira) |
| SG007 | MEDIUM | CORS aberto para qualquer site |
| SG008 | MEDIUM | cookie de sessão sem SECURE/HTTPONLY |
| SG009 | MEDIUM | `verify=False` (SSL desligado) |
| SG010 | MEDIUM | `\|safe` em template Jinja (XSS) |
| SG011 | CRITICAL | chave de API OpenAI/Gemini/Anthropic/Stripe no código |
| SG012 | HIGH | menção a `service_role` no front-end |
| SG013 | CRITICAL | chave **service_role** do Supabase dentro do front-end |
| SG014 | HIGH | `.env` existe mas não está no `.gitignore` |
| SG015 | MEDIUM | rota `/admin` sem decorator de login |
| SG016 | HIGH | comando do sistema montado com texto (`os.system(f"...")`, `shell=True`) |
| SG017 | HIGH | `eval`/`exec` com dado do usuário |
| SG018 | HIGH | `pickle.loads(request...)` ou `yaml.load` sem `SafeLoader` |
| SG019 | HIGH | verificação do JWT desligada (`verify_signature: False`, alg `none`) |
| SG020 | MEDIUM | `redirect(request.args...)` (open redirect) |
| SG021 | HIGH | caminho de arquivo vindo do usuário: `send_file`/`open`/`os.path.join` com `request.args` (path traversal) |
| SG022 | MEDIUM | upload salvo com `arquivo.filename` sem `secure_filename` |
| SG023 | HIGH | `.sql`: `create table` sem `enable row level security` |
| SG024 | HIGH | `.sql`: `disable row level security` |
| SG025 | HIGH | `.sql`: policy `using (true)` para anon/public (MEDIUM se for só leitura ou só usuários logados alterando) |
| SG026 | MEDIUM | `.sql`: função `security definer` sem `set search_path` |
| SG027 | MEDIUM | `.sql`: `grant` de insert/update/delete/all para `anon` ou `public` |
| SG028 | MEDIUM | rotas POST com login por sessão e sem proteção CSRF |
| SG029 | MEDIUM | rota de login sem limite de tentativas |
| SG030 | LOW | app Flask sem cabeçalhos de segurança (CSP / `X-Frame-Options`) |
| SG031 | MEDIUM | bucket do Storage do Supabase público |
| SG032 | HIGH | chave secreta em variável pública (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`...) |
| SG033 | MEDIUM | XSS no front-end: dado dinâmico em `innerHTML`, `dangerouslySetInnerHTML`, `v-html`... |
| SG034 | HIGH | `eval` / `new Function` / `setTimeout('texto')` no front-end |
| SG035 | MEDIUM | token ou senha no `localStorage` / `sessionStorage` |
| SG036 | MEDIUM | recebe `postMessage` sem conferir `event.origin` |
| SG037 | MEDIUM | `postMessage(dados, '*')` |
| SG038 | MEDIUM | script de CDN sem `integrity` (SRI) |
| SG039 | MEDIUM | open redirect no front-end (`?next=`, `?redirect=`) |
| SG040 | LOW | requisição `http://` / `ws://` sem criptografia |
| SG041 | LOW | source maps públicos no build de produção |
| SG042 | MEDIUM | container roda como root (Dockerfile sem `USER`) |
| SG043 | HIGH | segredo fixo no Dockerfile (`ENV`/`ARG`) ou no docker-compose |
| SG044 | MEDIUM | `curl \| sh`: baixa script e executa sem conferir |
| SG045 | LOW | imagem base sem versão fixa (`:latest`) |
| SG046 | HIGH | container com acesso ao hospedeiro (`privileged`, `docker.sock`, `host`) |
| SG047 | HIGH | GitHub Actions: `pull_request_target` com checkout do código da PR |
| SG048 | HIGH | GitHub Actions: texto de PR/issue dentro de `run:` (injeção de comando) |
| SG049 | MEDIUM | GitHub Actions: action de terceiro sem hash de commit |
| SG050 | MEDIUM | GitHub Actions: `permissions: write-all` |

O SG001 também pega `app.run(` quebrado em várias linhas, e o SG004 também pega
SQL montado numa variável antes do `execute()`.

São regras por padrão de texto: rápidas e boas para pegar os erros mais
comuns, mas podem dar falso alarme. Em Python, docstrings e comentários não
contam (menos para as regras de segredo vazado), e achados em arquivos de
teste viram `LOW`. Para esses casos use a lista `ignore` ou
desligue a regra em `[custom] disable` no `security_gate.toml`.

## 7. Arquivo de configuração (`security_gate.toml`)

Criado com `--init-config`, fica na raiz do projeto e é lido automaticamente.
Opções da linha de comando sempre ganham do arquivo.

```toml
[gate]
fail_on = ["HIGH", "CRITICAL"]
# scanners = ["custom", "bandit", "osv-scanner", "gitleaks"]
exclude = true            # true = lista padrão (venv, node_modules, ...)
report_md = "relatorio_seguranca.md"
ai_prompt = "corrigir.txt"
quiet = false
ignore = ["SG015:app.py"] # falsos alarmes já analisados
exclude_examples = true   # examples/, demo/, tutorial/ só avisam (LOW)

[custom]
disable = []              # ex: ["SG006"]
```

Precisa de Python 3.11+ (ou `pip install tomli` em versões antigas).

---

Licença sugerida: MIT (é sua ferramenta — publique como open-source se quiser).
