# username-osint-guard

> **Audite a sua própria pegada digital — com defesa em primeiro lugar.**
> Um verificador blue-team de presença de username que responde a uma pergunta — *"onde meu username aparece?"* — com rate limiting, timeouts rígidos, nenhuma coleta de dados pessoais e um log de auditoria à prova de adulteração.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-31%2F31%20passando-brightgreen.svg)](#testes)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#instalação)
[![Dependencies](https://img.shields.io/badge/dependências-só%20stdlib-brightgreen.svg)](#instalação)

## Por que importa

Se você usa o mesmo handle em vários lugares, deveria saber onde ele aparece. Esta ferramenta mapeia a presença pública do **seu próprio** username numa lista configurável de sites — sem login, sem raspar dados pessoais e sem tocar nas contas de mais ninguém. Feita para defensores, analistas de SOC e qualquer pessoa auditando a própria exposição.

> **Inspirado no [Sherlock](https://github.com/sherlock-project/sherlock) do [Sherlock Project](https://github.com/sherlock-project)** — a ideia original. Esta é uma **reimplementação independente e defensiva, feita por Marcelo Sampaio**; **nenhum código foi copiado do Sherlock**. O Sherlock é MIT, e este projeto também.

## O que faz — e o que NÃO faz

| Faz | NÃO faz |
|---|---|
| Verifica presença/ausência de um username em URLs públicas de perfil | Login em qualquer site |
| Registra código HTTP + tempo de resposta | Ler ou guardar o corpo das respostas |
| Limita a taxa de requisições por site, limita concorrência e impõe timeouts rígidos | Raspar dados pessoais (nomes, e-mails, fotos, posts) |
| Grava log de auditoria à prova de adulteração (JSONL, cadeia SHA-256) | Verificar usernames que não são seus |
| Roda totalmente offline em modo `--demo` | Executar comandos de shell |

## Melhorias de segurança em relação ao conceito original

- **Trava de uso defensivo** — verificações ao vivo exigem `--confirm-own-account`. Sem essa confirmação explícita de que o username é seu (ou que você está autorizado a auditá-lo), a ferramenta se recusa a rodar.
- **Rate limiting + limite de concorrência** — intervalo mínimo por site (padrão 0,5 s) e no máximo 5 workers simultâneos (configurável). O conceito original dispara muitas requisições paralelas sem limitação.
- **Timeouts rígidos** — timeout por requisição (padrão 10 s), configurável.
- **Sem coleta de dados pessoais** — só presença/ausência + código de status são registrados. O corpo das respostas nunca é lido.
- **Sem seguir redirecionamentos** — redirects não são seguidos por padrão. Um `3xx` é relatado como `unknown`, nunca seguido silenciosamente até outro perfil.
- **Sem falsos positivos** — `403` / `429` / `3xx` / `5xx` são relatados como `unknown`, e não adivinhados como encontrado/não encontrado.
- **Log de auditoria à prova de adulteração** — cada execução adiciona uma entrada JSONL encadeada por SHA-256 (`prev_hash` + `hash`); adulteração é detectável com `AuditLog.verify()`.
- **Modo demo offline** — `--demo` usa um fetcher falso determinístico, então testes e demonstrações nunca tocam na rede.
- **Validação de entrada** — usernames devem seguir `^[A-Za-z0-9._-]{1,30}$` antes de qualquer requisição.
- **Allowlist / só sites conhecidos** — `--only-known-sites` e `--allowlist` limitam quais sites são verificados.
- **Somente stdlib** — nenhuma dependência de terceiros, então não há nada para auditar, fixar ou atacar via supply chain.

## Instalação

Requer Python 3.10+.

```bash
git clone https://github.com/Sampaio12/username-osint-guard.git
cd username-osint-guard
python -m unittest discover -s tests -v
```

Não é preciso instalar nada para rodar; `pip install -e .` também funciona e disponibiliza o comando `username-osint-guard`.

## Uso

```bash
# Demo offline (sem rede, sem confirmação)
python -m osint_guard Sampaio12 --demo

# Verificação ao vivo do SEU PRÓPRIO username (confirmação obrigatória)
python -m osint_guard Sampaio12 --confirm-own-account

# Relatório JSON em arquivo
python -m osint_guard Sampaio12 --confirm-own-account --format json --out report.json

# Só os sites conhecidos e estáveis
python -m osint_guard Sampaio12 --confirm-own-account --only-known-sites

# Só sites específicos
python -m osint_guard Sampaio12 --confirm-own-account --allowlist GitHub,GitLab,Dev.to

# Lista personalizada de sites (ver examples/sites.json)
python -m osint_guard Sampaio12 --confirm-own-account --sites examples/sites.json

# Ajustar a "educação" das requisições
python -m osint_guard Sampaio12 --confirm-own-account --max-workers 3 --timeout 8 --rate-limit 1.0
```

Exemplo de saída:

```
username-osint-guard — defensive username-presence report
username: Sampaio12
checked: 18  found: 4  not found: 14  unknown: 0
------------------------------------------------------------
[FOUND    ] GitHub          200  https://github.com/Sampaio12
[not found] Instagram       404  https://www.instagram.com/Sampaio12
...
```

### Script de demonstração

```bash
python examples/demo.py
```

Roda a demo offline, imprime os relatórios em texto e JSON e grava uma entrada de auditoria encadeada em `examples/demo-audit.jsonl`.

## Configuração

### Arquivo personalizado de sites

Uma lista JSON (ou `{"sites": [...]}`) de objetos:

```json
[
  {
    "name": "GitHub",
    "url_template": "https://github.com/{username}",
    "method": "HEAD",
    "exists_statuses": [200],
    "missing_statuses": [404],
    "known": true
  }
]
```

Ver [`examples/sites.json`](examples/sites.json).

### Log de auditoria

Cada execução (salvo `--no-audit-log`) adiciona uma entrada em `audit.jsonl` (configurável com `--audit-log`): timestamp, username, modo (`live`/`demo`), sites verificados, resumo e códigos de status — encadeados por SHA-256. Para verificar:

```python
from osint_guard.audit import AuditLog
print(AuditLog("audit.jsonl").verify())
```

## Estrutura do projeto

```
osint_guard/
  __init__.py   API pública
  __main__.py   python -m osint_guard
  cli.py        argumentos, relatórios, trava de uso defensivo
  checker.py    validação, rate limiting, verificação concorrente, fetchers
  sites.py      catálogo de sites + carregamento JSON / filtros
  audit.py      log de auditoria JSONL com cadeia SHA-256
examples/
  demo.py       demonstração offline
  sites.json    exemplo de lista personalizada de sites
tests/
  test_osint_guard.py   suíte unittest (sem rede real)
```

## Testes

```bash
python -m unittest discover -s tests -v
```

**31/31 testes passando.** Todos os testes rodam offline: HTTP real só contra um `http.server` local em `127.0.0.1`; o resto usa fetchers falsos injetados.

## Créditos

- **Ideia original:** [Sherlock](https://github.com/sherlock-project/sherlock), do Sherlock Project (MIT)
- **Reimplementação defensiva:** [Marcelo Sampaio](https://github.com/Sampaio12)

## Licença

MIT — ver [LICENSE](LICENSE). O projeto original Sherlock também é MIT; este projeto é uma reimplementação independente, não um fork.

## Autor

**Marcelo Sampaio** ([@Sampaio12](https://github.com/Sampaio12)) — 3º Sargento do Exército Brasileiro · TI / Cybersecurity · Hacker ético, Python, Linux.
