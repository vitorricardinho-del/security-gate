# Histórico de versões

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
Versões seguem [SemVer](https://semver.org/lang/pt-BR/): `MAIOR.MENOR.CORREÇÃO`.

## [5.20.0] — 2026-12-22

Problemas que o gate deixava passar. **Pode criar avisos novos.**

### Adicionado
- **SG057 (HIGH)**: policy do RLS que decide a permissão por `user_metadata`,
  que o próprio usuário edita.
- **SG058 (MEDIUM)**: view materializada no schema `public`, que não tem RLS
  (HIGH se lê `auth.users`).
- **sg-taint-py-xlsx-path (MEDIUM)**: `openpyxl.load_workbook` com caminho
  vindo da requisição. Arquivo enviado (`request.files`) não conta.

### Mudado
- `SG025` (MEDIUM) reconhece policy de escrita que só pergunta se o usuário
  está logado: `auth.uid() is not null`, `auth.role() = 'authenticated'`.
- `SG029` (MEDIUM): ter o Flask-Limiter no projeto não basta mais; o limite
  precisa valer para a rota de login. `user.bloqueado` também não conta.
- `SG056` avisa quando a view lê `auth.users`.

### Corrigido
- `sg-taint-py-path` voltou a acusar a variável que começa como `io.BytesIO` e
  depois recebe um caminho do usuário (falha da 5.19.0).
- Alarme falso HIGH do semgrep (`python.sh.*`) em variável chamada `sh` que não
  é a biblioteca de comandos, como a aba de uma planilha. Se o arquivo importa a
  `sh`, ou se não dá para ter certeza, o achado continua.

## [5.19.0] — 2026-12-21

Correções achadas ao usar o gate num projeto Flask + Supabase real.

### Adicionado
- **SG056 (HIGH)**: view do Supabase sem `security_invoker`, que lê as tabelas
  como dona e passa por cima do RLS (CWE-863, A01:2021). Reconhece o `alter
  view` em outro arquivo e a ordem das migrações numeradas. MEDIUM quando a
  view já filtra por `auth.uid()`/`auth.jwt()`.
- Campo `incompleto` no JSON.

### Mudado
- Scanner com erro ou tempo esgotado: o resultado agora é **⚠ INCOMPLETO**, e
  não mais "✔ PASSOU — mas incompleto", no terminal, Markdown, HTML e texto
  para a IA. Vale também quando nenhum scanner rodou. Os campos
  `resultado`/`result` do JSON não mudaram.
- **Código de saída 3 quando todos os scanners dão erro** (antes era `0`): nada
  foi conferido, então o CI não pode ficar verde. Na GitHub Action, `result`
  vira `error`. Se só parte falhar, continua `0`; com `--strict`, continua `1`.
- pip-audit e osv-scanner guardam até 60s do tempo limite para a consulta
  reserva: a consulta completa tem 240s dos 300s padrão.

### Corrigido
- **semgrep** com `SEMGREP_SEND_METRICS=off` não falha mais: usa pacotes fixos
  no lugar do `--config auto`.
- **pip-audit e osv-scanner** com versões que conflitam entre si: explicam o
  motivo, conferem o que dá sem resolver dependências e dizem o que ficou sem
  conferir.
- Menos alarme falso: `SG033` com textos fixos somados ou escolhidos por
  ternário; `sg-taint-py-path` com arquivo em memória (`io.BytesIO`); `SG029`
  reconhece limite próprio que responde 429, com qualquer nome.
- `SG033` agora vê o dado dinâmico somado na linha de baixo
  (`el.innerHTML = '<b>'` + quebra de linha + `+ nome`), que antes escapava.

## [5.18.0] — 2026-12-10

O gate vira uma GitHub Action de uma linha:
`uses: vitorricardinho-del/security-gate@v5`.

### Adicionado
- **GitHub Action**: o gate vira uma linha no workflow do projeto,
  `uses: vitorricardinho-del/security-gate@v5`. Instala o gate (da mesma
  versão da tag) e os scanners, mostra o resumo na página da execução, envia o
  SARIF para a aba Security, guarda os relatórios e falha o check se o gate
  reprovar. Entradas `path`, `fail-on`, `scanners`, `args`, `lang`,
  `install-scanners`, `upload-sarif`, `upload-report`, `fail` e
  `python-version`; saídas `result`, `exit-code`, `sarif`, `report-html` e
  `report-md`. As entradas chegam ao script por variável de ambiente (sem
  risco de script injection).
- A cada Release, o workflow de publicação move a tag principal (ex: `v5`)
  para a nova versão.
- Workflow `action` testa a própria Action no Linux e no Windows (projeto
  limpo passa, projeto com problema reprova, opção inválida vira `error`) e
  com todos os scanners instalados.

### Mudado
- `--init-ci` cria um workflow de uma linha que usa a Action e não copia mais
  o `security_gate.py` para o projeto. Workflows criados antes continuam
  funcionando.

## [5.17.0] — 2026-12-09

Dependência vulnerável que está sendo explorada de verdade sobe de gravidade:
CVE no catálogo KEV da CISA vira CRITICAL e EPSS alto vira HIGH.

### Adicionado
- **Prioridade pela exploração real nas dependências (CISA KEV e EPSS).** Para
  cada dependência vulnerável com CVE, o gate consulta o catálogo KEV da CISA
  (CVE explorada de verdade → **CRITICAL**) e o EPSS do FIRST (chance de
  exploração em 30 dias ≥ `epss_threshold`, padrão 10% → pelo menos **HIGH**).
  Nunca rebaixa; a gravidade original fica registrada.
- Aparece no terminal (linha ⚠ com KEV, EPSS e "era MEDIUM"), no resumo de
  dependências, no Markdown, no HTML (etiquetas e busca), no texto para a IA,
  no JSON (`kev`, `epss`, `epss_percentile`, `original_severity` em cada
  achado e o bloco `exploracao_real`) e no SARIF (`cisaKev`, `epss`,
  `originalSeverity`).
- Opções `--no-exploit-intel`, `--epss-threshold N` e, no toml,
  `exploit_intel` e `epss_threshold`.
- Cache de 1 dia na pasta de cache do usuário (`SECURITY_GATE_CACHE` muda o
  local). Sem internet, usa a última cópia ou segue sem a informação, com
  aviso. Só consulta quando há dependência vulnerável com CVE.

### Notas
- Baseline e exceções continuam valendo: a mensagem do achado não muda, então
  o fingerprint do baseline é o mesmo.

## [5.16.0] — 2026-12-09

Todo achado agora traz CWE e categoria do OWASP Top 10 2021. O resultado
(PASSOU/REPROVOU) e o baseline não mudam: é informação a mais.

### Adicionado
- **CWE e OWASP Top 10 2021 em todos os achados.** As 55 regras próprias e as
  17 regras de fluxo de dado têm CWE e categoria OWASP (ex: SG004 → CWE-89,
  A03:2021 Injection). Do bandit (`issue_cwe`) e do semgrep (`metadata.cwe` e
  `metadata.owasp`) a classificação vem da própria regra. Segredo vazado
  (gitleaks) vira CWE-798 / A07 e dependência vulnerável CWE-1395 / A06.
- A classificação aparece no terminal, no Markdown (coluna Regra), no HTML
  (etiqueta com link para cwe.mitre.org, e entra na busca), no JSON (campos
  `cwe` e `owasp` de cada achado), no texto para a IA e no `--list-rules`.
- SARIF: cada regra ganha as tags `external/cwe/cwe-089` e
  `external/owasp/owasp-a03` (o formato que o GitHub usa na aba Security) e
  `helpUri` com a página da CWE.
- Achados agrupados herdam a CWE de outro scanner quando o principal não tem.

## [5.15.0] — 2026-12-09

Exceções com prazo de validade, política de segurança do projeto e README
reorganizado. Sem `until` nas exceções, o resultado do gate não muda.

### Adicionado
- **Exceções com prazo de validade e responsável**:
  `# gate: ignore SG001 until=2027-03-01 owner=vitor (motivo)`. Depois da data
  a exceção deixa de valer e o achado volta a contar (e a reprovar), marcado
  com `[exceção vencida em ...]`. Data inválida também não vale (o gate não
  aceita uma exceção que não consegue conferir).
- A lista `ignore` do `security_gate.toml` (e o `--ignore`) aceita o mesmo:
  `"SG015:app.py until=2027-03-01 owner=vitor"` ou uma tabela
  `{ rule = "...", until = 2027-03-01, owner = "...", reason = "..." }`.
- Exceções vencidas, com data inválida ou que vencem em até 30 dias aparecem
  no terminal, no Markdown, no HTML e no JSON (campo novo
  `excecoes_com_validade`), com o local e o responsável.
- `expires=` funciona como sinônimo de `until=`. Sem `until`, tudo continua
  igual.

### Corrigido
- `security_gate.toml` salvo com BOM (UTF-8 do Bloco de Notas antigo ou
  `Set-Content -Encoding utf8` do PowerShell 5) dava "Invalid statement" e a
  configuração inteira era ignorada. Agora é lido normalmente.
- `# gate: ignore` na **primeira linha** de um arquivo com BOM não era
  reconhecido como comentário. Num baseline antigo, achados da linha 1 desses
  arquivos podem aparecer uma vez como novos: rode `--baseline-create` de novo.

### Projeto
- `SECURITY.md`: como reportar vulnerabilidades no próprio gate (em
  particular, pelo GitHub Security Advisories), versões com suporte, prazos,
  o que conta e o que não conta como vulnerabilidade e como o gate se protege.
- README reorganizado por assunto, com sumário, tabela completa das regras
  (SG001 a SG055) e referência de todas as opções da linha de comando.

## [5.14.0] — 2026-12-09

Menos ruído em MEDIUM/LOW nos apps limpos do benchmark (pallets/flask,
microblog, node-express-realworld). A camada que reprova (HIGH/CRITICAL) não
mudou. No flask, os 3 avisos MEDIUM de `examples/` viram LOW; no microblog, o
SG033 da `base.html:99` some.

### Adicionado
- Código em `examples/`, `example/`, `samples/`, `sample/`, `demo/`, `demos/`,
  `tutorial/` e `tutorials/` (em qualquer nível do caminho) é tratado como
  arquivo de teste: achados das regras próprias, do bandit e do semgrep viram
  LOW, com a marca `[código de exemplo: era MEDIUM]`. Segredo vazado continua
  grave. Ligado por padrão; desliga com `exclude_examples = false` no
  `security_gate.toml` ou com `--no-exclude-examples`.
- Auto-teste passo 30.

### Corrigido (alarmes falsos)
- SG033 (XSS) não acusa mais string fixa com `{{ ... }}` do Jinja dentro
  (`el.innerHTML = '<img src="{{ url_for('static', filename='x.gif') }}">'`):
  as aspas aninhadas enganavam a exceção de "texto fixo". O `{{ __html: ... }}`
  do React continua sendo analisado normalmente.
- SG033 não acusa mais atribuição quebrada em duas linhas quando o valor da
  linha de baixo é texto fixo (`el.innerHTML =` / `'<p>carregando</p>';`).
  Variável, `${...}`, concatenação e chamada de função continuam acusadas.
- Hash bcrypt em **comentário** (regra `detected-bcrypt-hash` do semgrep) não
  vira mais achado: é hash de senha, não credencial viva. Se o semgrep não
  devolver o texto da linha (`requires login`), o gate lê a linha do arquivo.
  As outras regras de segredo (api key, private key...) continuam valendo em
  comentário.
- SG010 (`|safe`) só acusa dentro de `{{ ... }}` ou `{% ... %}`. Antes acusava
  o texto "Filtro |safe no template" dentro do próprio relatório HTML do gate
  (e qualquer página que só citasse `|safe`).

### Projeto
- O repositório passa no próprio gate: o CI (`tests.yml`) roda
  `security_gate.py . --only custom --exclude` a cada push.
- `publish.yml`: `pypa/gh-action-pypi-publish` presa pelo hash do commit
  (v1.14.3), e não pela etiqueta `release/v1` (SG049).
- As chaves falsas que os testes usam de propósito estão marcadas na própria
  linha com `# gate: ignore REGRA (motivo)`.

### Corrigido
- pip-audit em projeto **sem `requirements.txt`** auditava o Python que roda o
  gate (pip, semgrep, mcp...), e não o projeto: reprovava por pacotes que nem
  eram do app, com o local `(ambiente)`. Agora audita o `pyproject.toml`
  (tabela `[project]`) quando existe, e pula com aviso quando não há nenhum dos
  dois. O achado aponta a linha do pacote no `pyproject.toml`. Para Poetry,
  Pipfile e lockfiles, o osv-scanner continua cobrindo.

## [5.13.0] — 2026-12-07

Versão guiada por um benchmark com 8 apps reais do GitHub. Detalhes em
[docs/benchmark.md](docs/benchmark.md). Precisão dos achados que reprovam:
67% → 98%. Recall nas falhas conhecidas: 57% → 75%. Alarmes falsos que
reprovavam apps limpos: 21 → 0.

### Adicionado
- SG053: filtro `$where` do Mongo montado com texto (NoSQL injection).
- SG054: `autoescape` desligado no Jinja/Swig e similares (XSS).
- SG055: segredo de sessão/cookie/JWT fixo no código JavaScript.
- Regra de fluxo `sg-taint-js-ssrf` também entende `needle`, `request` e `superagent`.
- `--only` aceita vírgula: `--only semgrep,bandit`.

### Corrigido (alarmes falsos)
- SG023 ("tabela sem RLS") só vale em projeto que usa Supabase. Antes acusava
  qualquer `create table` (SQLite, Prisma, Postgres atrás de back-end próprio).
- Biblioteca de terceiros copiada para o projeto (jquery.js, materialize.js,
  `vendor/`, banner `/*! Lib v1.2`, bundle minificado sem `.min`) só é checada
  para segredo vazado, como já era com `.min.js`.
- SG034 (`eval`) em `.html` só olha `<script>` e atributos `on...=`, não o texto
  da página.
- Achados do bandit e do semgrep em arquivos de teste viram LOW, como já
  acontecia com as regras próprias (segredo vazado continua grave).
- SG002 (`SECRET_KEY` fixa) em arquivo de teste vira LOW.
- B324 do bandit (md5/sha1) só reprova quando a linha mexe com senha.
- SG006 não acusa a definição `def render_template_string(...)`.
- A pasta `env/` só é pulada quando é mesmo um virtualenv. Antes,
  `config/env/*.js` nunca era lido.

## [5.12.0] — 2026-12-07

### Adicionado
- `--lang en`: tudo em inglês. Isso inclui o relatório no terminal,
  Markdown, HTML, SARIF, o texto para a IA, a mensagem e a dica de cada
  regra (próprias, fluxo de dado e Supabase ao vivo), avisos, erros e
  a ajuda (`--help`).
- Também por `SECURITY_GATE_LANG=en` ou `lang = "en"` no `security_gate.toml`.
  Ordem: linha de comando > variável > toml > português.
- `--init-config` e `--init-ci` com `--lang en` criam os arquivos em inglês
  (o workflow já roda o gate com `--lang en`).
- JSON: campos `result` (`PASSED`/`FAILED`) e `idioma`. Os campos antigos
  continuam iguais.
- Auto-teste passo 29.

### Notas
- O português continua o padrão e a saída em português não mudou.
- A tradução é feita no fim, depois do baseline: um baseline criado em
  português continua valendo rodando em inglês (e o contrário).
- Teste automático confere que todo texto tem tradução, com os mesmos
  `{campos}`, e que não sobra tradução sem uso.
- O auto-teste (`--self-test`) continua em português.

## [5.11.0] — 2026-12-07

### Adicionado
- `--supabase-live`: testa o RLS no Supabase de verdade, como um visitante
  (chave anon/publishable). Só leitura: nunca grava, altera ou apaga.
  - SG051 a chave anon lê linhas de uma tabela (HIGH; CRITICAL com
    colunas sensíveis como email, senha, token, cpf, telefone);
  - SG052 a chave anon lista arquivos de um bucket do Storage (MEDIUM).
- Tabelas vêm da API do Supabase, de `.from()`/`.table()` no código e de
  `create table` nas migrações; buckets de `storage.from()`, do SQL e da API.
- URL e chave por `--supabase-url`/`--supabase-key`, pelas variáveis
  `SUPABASE_URL`/`SUPABASE_ANON_KEY` ou pelo `.env*` do projeto
  (aceita os prefixos `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`...).
- `[supabase] public_tables` / `public_buckets` no toml para o que é público
  de propósito.
- Auto-teste passo 28.

### Segurança
- Recusa a chave `service_role`/`sb_secret_` (passaria por cima do RLS).
- Chave recusada pelo Supabase vira erro do scanner, e não um falso PASSOU.
- Nenhum valor das linhas vai para o relatório, só nomes de coluna e contagem.

## [5.10.0] — 2026-12-07

### Adicionado
- Regras de fluxo de dado (taint) passadas ao semgrep junto com o
  `--config auto`. Seguem o dado da requisição (Flask, Django/DRF,
  Express, Koa, Next) até o ponto perigoso, passando por variáveis:
  - Python: `sg-taint-py-sqli`, `-cmdi`, `-ssti`, `-path`, `-ssrf`,
    `-redirect`, `-eval`, `-deserial`;
  - JavaScript/TypeScript: `sg-taint-js-sqli`, `-cmdi`, `-path`, `-ssrf`,
    `-redirect`, `-eval`, `-xss`, `-nosqli`, `-postgrest` (filtro `.or()`
    do Supabase).
- Limpezas reconhecidas: `int()`, `secure_filename`, `os.path.basename`,
  `url_for`, `shlex.quote`, `path.basename`, `String()`, `escapeHtml`...
- Dica de correção em português nos achados dessas regras e id curto no
  relatório (`sg-taint-py-sqli`, sem o caminho do arquivo temporário).
- `--no-taint` e `semgrep_taint = false` (toml) para desligar.
- `--export-semgrep-rules ARQUIVO` salva as regras para usar no semgrep direto.
- `--list-rules` mostra também as regras de fluxo de dado.
- Categorias de agrupamento `ssrf` e `nosql-injection`.
- Exemplos anotados em `tests/fixtures/taint/` e teste que roda o semgrep
  de verdade neles (job Linux do GitHub Actions instala o semgrep).
- Auto-teste passo 27.

## [5.9.0] — 2026-12-06

### Adicionado
- Regras de infraestrutura (Dockerfile, docker-compose, GitHub Actions):
  - SG042 container roda como root (sem `USER` no último estágio);
  - SG043 segredo fixo em `ENV`/`ARG` (HIGH) ou no compose (MEDIUM);
  - SG044 `curl | sh` no `RUN` ou no `run:` do workflow;
  - SG045 imagem base sem versão ou `:latest`;
  - SG046 compose com `privileged`, `docker.sock`, rede/pid do host, `SYS_ADMIN`;
  - SG047 `pull_request_target` com checkout do código da PR;
  - SG048 injeção de comando: contexto de PR/issue dentro de `run:`/`script:`;
  - SG049 action de terceiro sem hash de commit;
  - SG050 `permissions: write-all`.
- Lê `Dockerfile`, `Dockerfile.*`, `*.dockerfile` e `Containerfile`.
- Categorias de agrupamento `container-root`, `gha-pr-target`,
  `gha-injection` e `unpinned-action`.
- Auto-teste passo 26 (infraestrutura).

## [5.8.0] — 2026-12-06

### Adicionado
- Regras de front-end (JS/TS/React/Vue/Svelte/Angular e `<script>` em `.html`):
  - SG033 XSS (`innerHTML`, `insertAdjacentHTML`, `document.write`,
    `$(...).html()`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`,
    `bypassSecurityTrust*`), ignorando texto fixo e `DOMPurify.sanitize`;
  - SG034 `eval` / `new Function` / `setTimeout('texto')`;
  - SG035 token ou senha no `localStorage` / `sessionStorage`;
  - SG036 ouvinte de `message` sem conferir `event.origin`;
  - SG037 `postMessage(..., '*')`;
  - SG038 script de CDN sem `integrity` (SRI);
  - SG039 open redirect no navegador;
  - SG040 `fetch`/`axios`/`WebSocket` com `http://` ou `ws://`;
  - SG041 source maps públicos (`productionBrowserSourceMaps`, `sourcemap: true`).
- Categorias de agrupamento `xss`, `postmessage`, `sri` e `token-storage`.
- Lê também `.cjs`, `.svelte` e `.astro`.
- Auto-teste passo 25 (front-end).

### Alterado
- Pastas de build de front-end (`.next`, `.nuxt`, `.svelte-kit`, `.output`,
  `.vercel`, `.turbo`, `coverage`) entram na lista padrão de exclusão.
- Arquivos `.min.js` só passam pelas regras de segredo vazado.
- README: instalação pelo PyPI (`pip install security-gate`), selo do PyPI
  e recomendação de usar `pipx` (ambiente separado para os scanners).
- Ações do GitHub atualizadas (checkout v7, setup-python v7,
  upload-artifact v7, download-artifact v8), inclusive no workflow que o
  `--init-ci` cria. Tira o aviso de Node.js 20 obsoleto.

## [5.7.0] — 2026-12-06

### Adicionado
- SG031: bucket do Storage do Supabase público (SQL `insert`/`update` em
  `storage.buckets`, `createBucket`/`create_bucket` com `public: true`).
- SG032: chave secreta em variável pública (`NEXT_PUBLIC_`, `VITE_`,
  `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`), em código e nos
  arquivos `.env*` (mesmo os que estão no `.gitignore`).
- Pronto para o PyPI: `[project.urls]`, `MANIFEST.in` e workflow
  `publish.yml` com Trusted Publishing (publica a cada Release, sem token).

### Corrigido
- SG011 acusava palavras comuns como chave (`asterisk-linking-...` contém
  `sk-linking-...`). Agora a chave precisa começar como palavra separada, e
  um `sk-` sem prefixo conhecido precisa ter algum número.
- SG009 não acusa mais `self._verify = False` nem `def f(verify=False)`.

### Alterado
- Em Python, docstrings e comentários no fim da linha não contam mais para
  as regras de código. As regras de segredo vazado continuam lendo tudo
  (uma chave num comentário vazou do mesmo jeito).
- Achados em arquivos de teste (`tests/`, `test_*.py`, `*_test.py`,
  `*.spec.ts`, `__tests__/`) viram `LOW`, exceto segredo vazado.
- Medido no código de 80+ bibliotecas conhecidas: alarmes que reprovariam
  caíram de 82 para 16.

## [5.6.0] — 2026-12-05

### Adicionado
- SG028: rotas POST/PUT/DELETE com login por sessão e sem proteção CSRF
  (`CSRFProtect`, `FlaskForm` ou `SESSION_COOKIE_SAMESITE` Lax/Strict contam
  como proteção; APIs sem sessão não são acusadas).
- SG029: rota de login sem limite de tentativas (`flask-limiter` no projeto
  ou contador próprio na rota contam como limite).
- SG030 (LOW): app Flask sem cabeçalhos de segurança (Talisman,
  `after_request` com `X-Frame-Options`/CSP ou `<meta>` de CSP).
- As três olham o projeto todo (a proteção pode estar em outro arquivo),
  também no modo `--changed`, e ignoram arquivos de teste.

No app Flask + Supabase usado nos testes: 24 rotas POST sem CSRF, login sem
limite e nenhum cabeçalho de segurança.

## [5.5.0] — 2026-12-05

### Corrigido
- **Falso PASSOU:** scanner que quebrava (saída vazia ou inválida) era
  contado como "0 achados". Agora vai para "Com erro" com o motivo, e o
  resultado diz que ficou incompleto (`--strict` reprova). Vale para bandit,
  semgrep, pip-audit, osv-scanner e gitleaks. Encontrado num app real em que
  o pip-audit falhava por conflito de versões no `requirements.txt`.
- osv-scanner sem nenhum arquivo de dependências é "pulado", não erro.

### Adicionado
- Achados de dependência com a linha do pacote, a versão que corrige
  (`fix_version`) e a marca de dependência indireta (`indirect`).
- Resumo por pacote no terminal, no Markdown e no JSON (`dependencias`).
- gitleaks roda com `--redact`.

### Testado
- gitleaks 8.30.1 e osv-scanner 2.7.1 no Windows, pela primeira vez com os
  programas reais (antes só com saídas simuladas).

## [5.4.0] — 2026-12-05

### Adicionado
- Leitura de arquivos `.sql` com regras para o Supabase: SG023 (tabela sem
  RLS; o `enable row level security` pode estar em outra migração), SG024
  (RLS desligado), SG025 (policy `using (true)` aberta), SG026 (função
  `security definer` sem `search_path`) e SG027 (`grant` de escrita para
  `anon`/`public`). Entende comentários, textos e o corpo `$$...$$` das
  funções. `-- gate: ignore` funciona em SQL.
- Arquivos que o `.gitignore` ignora não reprovam mais (em qualquer scanner);
  o relatório mostra quantos ficaram de fora. `--no-gitignore` /
  `gitignore = false` desligam.

### Corrigido
- SG010 não acusa mais `tojson | safe` (o `tojson` já escapa o conteúdo).
- `host='0.0.0.0'` apontado pelo bandit e pelo semgrep vira um item só.

Encontrados testando um app Flask + Supabase real: 8 tabelas sem RLS que a
5.3 não via, 1 falso alarme do SG010 e 5 achados repetidos de uma pasta de
backup ignorada pelo git.

## [5.3.0] — 2026-12-05

### Adicionado
- Agrupamento de dependências: o mesmo pacote com a mesma vulnerabilidade
  (algum id ou apelido em comum: CVE, GHSA, PYSEC) vira um item só, venha do
  pip-audit, do osv-scanner ou dos dois. Testado com dados reais da base OSV
  (flask, requests e jinja2 antigos): as 15 vulnerabilidades dos dois
  scanners viram 15 itens, cada grupo com uma única CVE.
- Os achados de dependência guardam `package` e `aliases` (também no JSON).
- Regras próprias SG021 (path traversal: `send_file`/`open`/`os.path.join`
  com `request.args`) e SG022 (upload salvo sem `secure_filename`).

### Corrigido
- SG018 não acusa mais `yaml.load` em arquivos que importam `ruamel`
  (o `YAML().load` do ruamel é seguro). O `pickle.loads(request...)` continua
  sendo acusado em qualquer arquivo.

## [5.2.0] — 2026-12-05

### Adicionado
- Agrupamento: o mesmo problema apontado por scanners diferentes (mesmo
  arquivo, linha e categoria) vira um item só, com a maior gravidade e
  "também apontado por: ...". No exemplo com custom + bandit + semgrep:
  36 apontamentos → 19 problemas. `--no-group` / `group = false` desligam.
  SARIF, baseline e exceções continuam por scanner.
- Regras próprias SG016 (command injection), SG017 (`eval`/`exec` com dado
  do usuário), SG018 (pickle/`yaml.load` inseguro), SG019 (JWT sem
  verificação) e SG020 (open redirect).

### Corrigido
- SG009 não acusa mais `jwt.decode(..., verify=False)` (isso agora é o SG019).
- SG001 agora detecta `debug=True` em `app.run(...)` quebrado em várias linhas
  (formato do black). Antes só pegava quando tudo estava na mesma linha.
- SG004 agora detecta SQL montado numa variável antes do `execute()`
  (`q = f"SELECT ... {x}"` e depois `cur.execute(q)`), inclusive com `+=`.
  O achado aponta a linha do `execute` e diz em que linha o SQL foi montado.
  O mesmo SQL executado várias vezes gera um achado só.

## [5.1.0] — 2026-12-05

### Adicionado
- Instalação como pacote: `pip install .` cria o comando `security-gate`
  (também funciona `python -m security_gate`). O arquivo único continua
  funcionando sozinho, como antes.
- `pyproject.toml` com metadados, extras `[scanners]` e `[dev]`.
- Suíte de testes com `pytest` (`tests/`): 100+ testes, incluindo caso
  positivo e negativo para cada regra própria.
- `LICENSE` (MIT), este `CHANGELOG.md`, `.gitignore` e `.pre-commit-hooks.yaml`.
- Configuração do Ruff (qualidade de código) no `pyproject.toml`.

### Corrigido
- `--timeout 0` e `--jobs 0` eram aceitos em silêncio e trocados pelo valor
  padrão; agora dão erro de uso (código de saída 2).

### Alterado
- Ajustes de estilo apontados pelo Ruff, sem mudança de comportamento.

## [5.0] — 2026-12-05
### Adicionado
- `--sarif`: saída SARIF 2.1.0 (VS Code SARIF Viewer, aba Security do GitHub).
- `--report-html`: relatório HTML com gráfico, filtros e busca; offline;
  tema claro/escuro.
- `--init-ci`: cria o workflow do GitHub Actions.

## [4.0] — 2026-12-05
### Adicionado
- Baseline (`--baseline-create`): só problemas novos reprovam.
- Comentário `# gate: ignore REGRA (motivo)` para falso alarme no código.
- `--changed [REF]`: analisa só arquivos alterados no git.
- Scanners em paralelo, `--timeout`, `--jobs` e `--strict`.

## [3.0] — 2026-12-05
### Adicionado
- Scanner `custom` com 15 regras próprias para Flask/Supabase.
- Scanner `osv-scanner` (dependências Python e JavaScript).
- Arquivo de configuração `security_gate.toml` e lista de exceções.

## [2.0] — 2026-12-05
### Adicionado
- `--exclude`, `--report-json`, `--report-md`, `--ai-prompt`, `--quiet`.
### Corrigido
- Erro de codificação dos símbolos ✔/✘ no terminal do Windows.

## [1.0] — 2026-12-05
- Primeira versão: bandit, semgrep, pip-audit e gitleaks com política
  PASSOU/REPROVOU.
