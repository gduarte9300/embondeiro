# Colaborar

Toda a ajuda conta: código, testes em servidores reais, traduções e documentação. O [plano](docs/plano.md) é um bom sítio para escolher por onde começar.

## Preparar
Precisa de Go 1.26 ou mais recente.

```bash
go vet ./... && go test ./...
```

O teste completo usa serviços reais e **cria e apaga contas**. Corra-o só numa máquina descartável, depois de `instalar.sh`:

```bash
sudo apt install sshpass bind9-dnsutils curl
sudo E2E_SENHA='palavra-passe do admin' tests/e2e.py
```

## Antes do pull request
- Leia as [regras da arquitetura](docs/arquitetura.md#regras-que-não-se-quebram).
- Código e comentários em inglês; textos da interface em português.
- Corra `gofmt` e junte testes, sobretudo do que deve ser recusado.
- Uma alteração por pull request.
- Não copie código, ícones nem textos do cPanel ou de outros produtos fechados.
