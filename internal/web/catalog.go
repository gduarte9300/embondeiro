package web

import "html/template"

// Tool is one tile of an interface. To add a feature: add a Tool here, a
// template named after its Slug, and its actions in account.go or admin.go.
type Tool struct{ Slug, Name, Desc, Icon string }

type Group struct {
	Name  string
	Tools []Tool
}

var accountTools = []Group{
	{"Ficheiros", []Tool{
		{"ficheiros", "Gestor de ficheiros", "Carregar, editar e organizar", "folder"},
		{"copias", "Cópias de segurança", "Criar e descarregar cópias", "archive"},
		{"sftp", "Acesso SFTP", "Dados para ligar com FileZilla", "plug"}}},
	{"Bases de dados", []Tool{
		{"bases", "MariaDB / MySQL", "Bases, utilizadores e permissões", "db"}}},
	{"Domínios", []Tool{
		{"dominios", "Domínios", "Domínios e subdomínios", "globe"},
		{"dns", "Editor de zonas DNS", "Registos A, MX, TXT e outros", "nodes"}}},
	{"E-mail", []Tool{
		{"correio", "Contas de e-mail", "Criar caixas de correio", "mail"},
		{"reencaminhar", "Reencaminhamentos", "Enviar cópias para outro endereço", "forward"},
		{"aparelhos", "Ligar aparelhos", "Dados IMAP e SMTP", "phone"}}},
	{"Métricas", []Tool{
		{"visitas", "Visitas", "Acessos por dia e por página", "chart"},
		{"erros", "Erros", "Últimas mensagens de erro", "alert"}}},
	{"Segurança", []Tool{
		{"ssl", "SSL / TLS", "Certificados e Let's Encrypt", "lock"},
		{"seguranca", "Palavra-passe e 2 passos", "Proteger o acesso à conta", "key"}}},
	{"Software", []Tool{
		{"php", "Versão de PHP", "Escolher a versão do site", "code"}}},
	{"Avançado", []Tool{
		{"cron", "Tarefas cron", "Executar comandos com horário", "clock"}}},
}

var adminTools = []Group{
	{"Contas", []Tool{
		{"contas", "Listar contas", "Abrir, suspender e remover", "users"},
		{"criar", "Criar uma conta", "Novo cliente no servidor", "plus"}}},
	{"Pacotes", []Tool{
		{"pacotes", "Pacotes", "Limites oferecidos aos clientes", "box"}}},
	{"Segurança", []Tool{
		{"seguranca", "Palavra-passe e 2 passos", "Proteger este acesso", "key"}}},
}

// only for the server administrator
var rootTools = []Group{
	{"Revendedores", []Tool{
		{"revendedores", "Revendedores", "Quem pode criar contas", "tree"}}},
	{"Servidor", []Tool{
		{"servicos", "Serviços", "Estado e reinício", "server"},
		{"auditoria", "Registo de auditoria", "Quem fez o quê", "list"}}},
}

func find(gs []Group, slug string) *Tool {
	for _, g := range gs {
		for i := range g.Tools {
			if g.Tools[i].Slug == slug {
				return &g.Tools[i]
			}
		}
	}
	return nil
}

// Icons are original line drawings on a 24x24 grid.
var icons = map[string]string{
	"home":    "M4 11l8-7 8 7v9h-5v-6H9v6H4z",
	"folder":  "M3 6h6l2 3h10v10H3z",
	"archive": "M3 5h18v4H3zM5 9v10h14V9M10 13h4",
	"plug":    "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4",
	"db":      "M5 6c0-4 14-4 14 0v12c0 4-14 4-14 0zM5 6c0 4 14 4 14 0M5 12c0 4 14 4 14 0",
	"globe":   "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c-5 5-5 13 0 18 5-5 5-13 0-18z",
	"nodes":   "M9 4h6v5H9zM3 16h5v5H3zM16 16h5v5h-5zM12 9v4M5.500 16v-3h13v3",
	"mail":    "M3 6h18v13H3zM3 7l9 7 9-7",
	"forward": "M3 18c0-6 4-9 11-9M10 5l5 4-5 4M17 5l4 4-4 4",
	"phone":   "M7 3h10v18H7zM11 18h2",
	"chart":   "M4 4v16h16M8 16v-4M12 16V8M16 16v-6",
	"alert":   "M12 4l9 16H3zM12 10v4M12 17v.5",
	"lock":    "M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3",
	"key":     "M8 12a4 4 0 1 0 0 .1M12 12h9v4M17 12v3",
	"code":    "M8 7l-5 5 5 5M16 7l5 5-5 5M13 5l-2 14",
	"clock":   "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l4 2",
	"users":   "M9 11a3.500 3.500 0 1 0 0-.1M3 20c0-8 12-8 12 0M16 7a3 3 0 0 1 0 6M17 15c3 0 4 2 4 5",
	"plus":    "M12 5v14M5 12h14",
	"box":     "M4 8l8-4 8 4v9l-8 4-8-4zM4 8l8 4 8-4M12 12v9",
	"tree":    "M12 21v-9M12 15l-5-4M12 13l5-4M7 11a3 3 0 1 1 1-5 4.500 4.500 0 0 1 8-1 3 3 0 1 1 1 5",
	"server":  "M4 4h16v7H4zM4 13h16v7H4zM7 7.500h1M7 16.500h1",
	"list":    "M8 6h12M8 12h12M8 18h12M4 6h.5M4 12h.5M4 18h.5",
	"file":    "M6 3h8l5 5v13H6zM14 3v5h5",
	"exit":    "M14 4H5v16h9M10 12h11M17 8l4 4-4 4",
}

func icon(n string) template.HTML {
	return template.HTML(`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="` + icons[n] + `"/></svg>`)
}
