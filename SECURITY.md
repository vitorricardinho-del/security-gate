# Política de segurança

O Security Gate é uma ferramenta de segurança: uma falha **nele** pode deixar
passar um problema real ou expor o projeto de quem o usa. Reportes são muito
bem-vindos.

> **English:** please report vulnerabilities privately through
> [GitHub Security Advisories](https://github.com/vitorricardinho-del/security-gate/security/advisories/new),
> not in public issues. Reports in English are welcome. Details below.

## Versões com suporte

Só a versão mais recente recebe correções de segurança. Atualize antes de
reportar, se puder.

| Versão | Suporte |
|--------|---------|
| 5.16.x | ✅ |
| < 5.16 | ❌ |

## Como reportar

**Não abra issue pública** para uma vulnerabilidade.

Reporte em particular pelo GitHub:
**[Report a vulnerability](https://github.com/vitorricardinho-del/security-gate/security/advisories/new)**
(aba **Security** do repositório → *Report a vulnerability*). Só o
mantenedor vê o reporte.

Ajuda muito incluir:

- a versão (`security-gate --version`) e o sistema (Windows, Linux, Mac);
- o que acontece e qual o impacto;
- como reproduzir: o comando usado e um projeto mínimo de exemplo (sem
  segredos reais);
- se souber, uma ideia de correção.

## O que esperar

É um projeto mantido por uma pessoa, no tempo livre. Os prazos abaixo são o
objetivo, não uma garantia:

| Etapa | Prazo |
|-------|-------|
| Confirmar que recebi o reporte | até 5 dias |
| Avaliação inicial (é falha? qual gravidade?) | até 14 dias |
| Correção publicada (falha confirmada HIGH/CRITICAL) | até 30 dias |

Durante o processo eu te mantenho informado pelo próprio advisory. Quando a
correção sair, publico o advisory com o crédito para você (se quiser) e a
versão corrigida no [CHANGELOG](CHANGELOG.md). Peço que não divulgue a falha
antes disso.

## O que conta como vulnerabilidade

Falhas **no próprio Security Gate**, por exemplo:

- **Execução de código ou comando** ao escanear um projeto (um arquivo,
  nome de arquivo, `security_gate.toml` ou baseline feito para atacar quem
  roda o gate);
- **XSS no relatório HTML** ou injeção nos relatórios Markdown/SARIF a partir
  do conteúdo escaneado;
- **Vazamento de segredo**: o gate gravar ou mostrar o valor de um segredo
  encontrado, ou a chave usada no `--supabase-live`;
- **`--supabase-live` gravando, alterando ou apagando** dados, ou mostrando o
  valor de linhas do banco;
- **Leitura ou escrita fora** da pasta do projeto e dos arquivos de relatório
  pedidos (path traversal);
- **Falha no `--init-ci`** que gere um workflow inseguro (ex: injeção de
  comando no GitHub Actions);
- **Um jeito de fazer o gate dizer PASSOU** sem ter analisado (ex: scanner
  que quebra e vira "0 achados"), ou de esconder um achado sem
  `gate: ignore`.

## O que não conta (abra uma issue normal)

- **Falso negativo**: o gate não pegou um padrão inseguro. É limite de
  detecção, não falha de segurança do gate. Abra uma
  [issue](https://github.com/vitorricardinho-del/security-gate/issues) com
  um exemplo: vira regra nova.
- **Falso positivo** (alarme falso).
- Vulnerabilidades **nos scanners externos** (bandit, semgrep, pip-audit,
  osv-scanner, gitleaks): reporte ao projeto de cada um.
- Vulnerabilidades no **seu** projeto que o gate encontrou: corrija no seu
  projeto.
- Falhas que dependem de alguém já ter controle da máquina ou do ambiente
  Python de quem roda o gate.

## Como o gate se protege

O que o gate já faz para não virar um risco no seu projeto:

- **Não acessa a rede**, a não ser com `--supabase-live`. Os scanners
  externos podem acessar (ex: pip-audit e osv-scanner consultam bases de
  vulnerabilidades).
- **Roda os scanners sem shell**: os comandos são passados como lista, nunca
  com `shell=True`.
- **Não grava segredos**: o gitleaks roda com `--redact`.
- **Relatório HTML com escape**: todo texto que vem do código escaneado passa
  por `html.escape` antes de entrar na página.
- **`--supabase-live` é só leitura**: faz só `GET` e listagem, recusa a chave
  `service_role`/`sb_secret_` e usa do banco apenas o nome das colunas e a
  contagem de linhas.
- **Sem dependências obrigatórias** além do Python (só o `tomli` no
  Python 3.10), o que reduz o risco de cadeia de suprimentos.
- **Publicação no PyPI sem senha nem token** guardado (Trusted Publishing),
  e a action que publica (de terceiro) presa pelo hash do commit.
- **O gate passa no próprio código** a cada push, no CI.

Mesmo assim, rode o gate só em código em que você confia o suficiente para
abrir no editor: os scanners externos leem e interpretam os arquivos do
projeto.
