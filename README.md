# Embondeiro

Painel de controlo de alojamento web, livre e em português, com a hierarquia que a indústria já conhece: **servidor → revendedor → conta → caixas de correio**. Como o embondeiro: uma raiz, muitos ramos.

> **English:** Embondeiro ("baobab") is a free hosting control panel written in Go, following the familiar server → reseller → account model. Code and comments are in English, the interface is in Portuguese; translations are welcome.

> ⚠️ **Versão 0.1, experimental.** Experimente num servidor novo e sem dados importantes. Ainda não teve auditoria de segurança externa.

![Nível da conta](docs/img/conta.png)

| Servidor | Contas |
|---|---|
| ![](docs/img/servidor.png) | ![](docs/img/contas.png) |

## Os níveis

| Nível | Quem | O que faz |
|---|---|---|
| **Servidor** | administrador | tudo: contas, pacotes, revendedores, serviços, auditoria |
| **Revenda** | revendedor | cria pacotes e contas até ao seu limite; só vê as suas |
| **Conta** | cliente | os seus sites, bases, domínios, correio e ficheiros |

Quem está acima pode abrir a conta de quem está abaixo, sem saber a palavra-passe.

## O que já faz
- **Ficheiros:** gestor com edição e extração, SFTP, cópias de segurança completas
- **Bases de dados:** MariaDB, com utilizadores e permissões
- **Domínios:** domínios, subdomínios e editor de zonas DNS (BIND)
- **E-mail:** caixas, reencaminhamentos, IMAP e SMTP (Postfix + Dovecot)
- **Segurança:** Let's Encrypt, verificação em dois passos, registo de auditoria
- **Software:** versão de PHP por conta, tarefas cron, visitas e erros

## Instalar
Num VPS **novo** com Ubuntu 22.04 ou 24.04 (Debian 12 deve funcionar, mas ainda não foi testado):

```bash
git clone https://github.com/gduarte9300/embondeiro && cd embondeiro
sudo ./instalar.sh --nome srv.exemplo.com
```

O instalador mostra a palavra-passe do administrador. O painel fica em `https://srv.exemplo.com:2087`.

- **Portas a abrir:** 22, 25, 53 (TCP e UDP), 80, 443, 587, 993, 2087
- **DNS:** aponte `srv.exemplo.com`, `ns1.srv.exemplo.com` e `ns2.srv.exemplo.com` para o IP do servidor
- **Atualizar:** `git pull && sudo ./instalar.sh`
- **Perdeu a palavra-passe?** `sudo runuser -u embondeiro -- embondeiro iniciar` cria outra e desliga os 2 passos

## Limites conhecidos da 0.1
- O limite de disco é verificado pelo painel (carregar, editar, copiar), mas não impede o PHP nem o SFTP de o ultrapassar
- As cópias de segurança criam-se no painel; o restauro ainda é manual
- Sem DKIM nem antisspam: correio enviado pode cair em spam
- O painel, o IMAP e o SMTP usam um certificado autoassinado
- Sem phpMyAdmin nem webmail

Ver o [plano](docs/plano.md). Para colaborar: [CONTRIBUTING.md](CONTRIBUTING.md) e [arquitetura](docs/arquitetura.md).

## Licença
[AGPL-3.0](LICENSE). Projeto independente, sem relação com a cPanel, L.L.C. nem com a WebPros.
