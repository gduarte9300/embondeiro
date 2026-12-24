# Arquitetura

```
navegador ──HTTPS :2087──► embondeiro web ──socket unix──► embondeiro agente ──► nginx, PHP-FPM, MariaDB,
                           utilizador sem                   root, lista fechada    BIND, Postfix, Dovecot, cron
                           privilégios                      de ações
                           painel.db (logins)               /etc/embondeiro/accounts/*.json (estado)
```

Um só binário, dois processos:

- **web** (`internal/web`, `internal/store`): logins, hierarquia, limites dos pacotes e HTML. Se for comprometido, o atacante pode pedir ações do painel, mas não executar comandos arbitrários como root.
- **agente** (`internal/agent`): a única parte que corre como root. Valida tudo outra vez (`internal/valid`) e só toca em contas com ficheiro de estado próprio, nunca noutros utilizadores Linux.

## Regras que não se quebram
1. **Sem shell.** Os programas são chamados com argumentos separados (`run`), nunca com texto montado.
2. **Valores com gramática fechada.** Nada do que o utilizador escreve entra num ficheiro de configuração sem passar por `internal/valid`.
3. **Ficheiros do cliente, só como o cliente.** O agente lança `embondeiro fileop` com o uid da conta, e `os.Root` impede sair da pasta pessoal.
4. **O estado é a verdade.** As configurações são sempre geradas a partir do estado (`render.go`, funções puras), nunca editadas.
5. **Testar antes de aplicar.** `swap` corre `nginx -t` (ou equivalente) e repõe o ficheiro antigo se falhar.
6. **`canManage` em todos os pedidos.** A permissão não fica guardada na sessão.

## Acrescentar uma ferramenta
1. `internal/web/catalog.go`: junte um `Tool` ao grupo certo.
2. `internal/web/templates/conta.html`: crie o modelo `c-<slug>`.
3. `internal/web/account.go`: trate o `POST` `<slug>/<ação>`.
4. `internal/agent/actions.go`: registe a ação, com validação própria.
5. Junte testes, incluindo o que deve ser **recusado**.
