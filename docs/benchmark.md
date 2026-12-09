# Benchmark do security-gate (v5.12 → v5.13)

Data: 2026-12-07. Scanners: `custom` + `bandit` + `semgrep` (com as regras de
fluxo de dado). Comando em cada app:

```bash
security-gate <pasta do app> --only custom bandit semgrep --no-config --no-gitignore --report-json r.json
```

## Apps usados

Código baixado do GitHub como zip (sem histórico). Nada foi executado: o gate
só lê os arquivos.

| App | Tipo | Para que serve no teste |
|---|---|---|
| [we45/Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App) | Flask, vulnerável de propósito | recall |
| [anxolerd/dvpwa](https://github.com/anxolerd/dvpwa) | aiohttp + Postgres, vulnerável | recall |
| [dolevf/Damn-Vulnerable-GraphQL-Application](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | Flask + GraphQL, vulnerável | recall |
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) | Node/Express, vulnerável | recall |
| [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) | Django + labs, vulnerável | precisão |
| [pallets/flask](https://github.com/pallets/flask) | biblioteca madura | alarme falso |
| [miguelgrinberg/microblog](https://github.com/miguelgrinberg/microblog) | app Flask bem feito | alarme falso |
| [gothinkster/node-express-realworld-example-app](https://github.com/gothinkster/node-express-realworld-example-app) | API Express + Prisma | alarme falso |

## Resultado

| Medida | v5.12 | v5.13 |
|---|---|---|
| **Recall**: falhas conhecidas encontradas (28 no gabarito) | 16 (57%) | **21 (75%)** |
| **Precisão** dos achados que reprovam (HIGH/CRITICAL) | 126 de 188 (67%) | **131 de 134 (98%)** |
| Alarmes falsos que reprovam nos 3 apps limpos | 21 | **0** |

O `pallets/flask` reprovava com 12 alarmes falsos e agora passa. O microblog e
a API Express continuam reprovando, mas só por problemas reais (veja abaixo).

### Recall por app

| App | v5.12 | v5.13 | O que passou a ser achado |
|---|---|---|---|
| Vulnerable-Flask-App | 7/7 | 7/7 | — |
| dvpwa | 3/5 | 4/5 | XSS por `autoescape=False` (SG054) |
| DVGA | 3/8 | 3/8 | — |
| NodeGoat | 3/8 | 7/8 | NoSQL `$where` (SG053), SSRF com `needle`, `autoescape: false` (SG054), segredo do cookie (SG055) |

Ainda **não** encontradas (limites conhecidos):

- DVGA: injeção de comando, SSRF e escrita de arquivo. O dado passa por uma
  função auxiliar (`run_cmd(cmd)` → `os.popen(cmd)`). O bandit aponta o
  `os.popen` em `core/helpers.py`, mas não a rota que manda o dado. Seguir o dado
  entre funções exige análise entre funções (semgrep Pro).
- DVGA: XSS armazenado pela API GraphQL.
- dvpwa: proteção CSRF comentada no código.
- NodeGoat: ReDoS (expressão regular com `+` aninhado).

### O que eram os alarmes falsos (v5.12) e o que mudou

| Alarme falso | Quantos | Correção na v5.13 |
|---|---|---|
| "Tabela sem RLS" em SQL de projeto que nem usa Supabase (SQLite do Flask, Prisma, Postgres próprio) | 15 | SG023 só vale se o projeto cita o Supabase (dependência, `.env`, pasta `supabase/`, ou SQL com `auth.uid()`, `to anon`, `storage.buckets`, RLS) |
| `eval()` citado no **texto** de páginas de tutorial em HTML | 20 | Em `.html`, SG034 só olha `<script>` e atributos `on...=` |
| Código de bibliotecas copiadas (jquery.js, materialize.js, bundles minificados) | 6 | Biblioteca de terceiros (nome conhecido, `vendor/`, banner `/*! Lib v1.2`, linhas gigantes) só é checada para segredo vazado |
| Achados em arquivos de teste: `verify=False` e `debug=True` do bandit, `SECRET_KEY = "test key"` | 16 | Bandit e semgrep em teste viram LOW (como já era nas regras próprias, menos segredo vazado). SG002 em teste também vira LOW |
| md5/sha1 sem uso de segurança (Gravatar, assinatura do Flask) | 2 | B324 do bandit só reprova se a linha mexe com senha |
| bcrypt em comentário (`detected-bcrypt-hash` do semgrep) | 3 | continua (veja abaixo) |
| **Total** | **62** | |

Também corrigido, mas fora da conta porque não reprova (MEDIUM): `def
render_template_string(...)`, a própria definição da função no código do Flask,
era acusada pela SG006.

Alarme falso que continuava na v5.13: 3 hashes bcrypt em **comentários** do
NodeGoat, apontados pela regra `detected-bcrypt-hash` do semgrep. Corrigido na
v5.14 (hash bcrypt em comentário é descartado; conferido com saída sintética do
semgrep, sem rodar o registry de novo).

### Outras correções que o benchmark mostrou

- A pasta `env/` era sempre pulada, como se fosse virtualenv. No NodeGoat, era
  ali que ficava o `config/env/all.js` com o segredo. Agora `env/` só é pulada
  quando é mesmo um virtualenv (tem `pyvenv.cfg` ou `activate`).
- `--only semgrep,bandit` (com vírgula) passou a funcionar. Antes avisava
  "scanner desconhecido" e não rodava nada.

## Como os achados foram classificados

- **Recall**: um gabarito de 28 falhas, cada uma com arquivo e faixa de linhas,
  tirado da lista do próprio app (README do DVGA) ou do código
  (`autoescape: false`, `$where`, `eval(req.body…)`…). Conta como encontrada
  se algum scanner aponta aquele arquivo e faixa de linhas.
- **Precisão**: todos os achados HIGH/CRITICAL (os que reprovam) foram
  classificados como problema real ou alarme falso, conferindo o código. Os
  critérios de alarme falso estão na tabela acima. O resto foi conferido como
  problema real. Exemplos: `os.system('pybabel ... ' + lang)` e o open
  redirect do microblog (`/\evil.com` passa pela checagem de `netloc`), e o
  `Dockerfile` sem `USER`.
- Os achados LOW/MEDIUM não entram na precisão: eles avisam, mas não reprovam.
