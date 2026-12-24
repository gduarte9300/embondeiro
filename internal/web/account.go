package web

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"embondeiro/internal/agent"
)

func (w *Web) state(c *ctx) (agent.Account, error) {
	var a agent.Account
	err := w.ag.Do(c.r.Context(), "account.get", agent.Req{User: c.acc.Name}, &a)
	return a, err
}

func (w *Web) accountHome(c *ctx) error {
	a, err := w.state(c)
	if err != nil {
		return err
	}
	var u agent.Usage
	if err := w.ag.Do(c.r.Context(), "account.usage", agent.Req{User: c.acc.Name}, &u); err != nil {
		return err
	}
	p, err := w.db.Package(c.acc.PackageID)
	if err != nil {
		return err
	}
	w.page(c, "conta", accountTools, "", "/conta", map[string]any{"A": a, "Usage": u, "Pkg": p, "Disk": u.DiskMB + u.DBMB})
	return nil
}

func (w *Web) accountPage(c *ctx) error {
	slug := c.r.PathValue("slug")
	if find(accountTools, slug) == nil {
		return errForbidden
	}
	a, err := w.state(c)
	if err != nil {
		return err
	}
	d := map[string]any{}
	dom := c.r.URL.Query().Get("dominio")
	if !a.OwnsDomain(dom) {
		dom = a.Domains[0].Name
	}
	switch slug {
	case "ficheiros":
		p := c.r.URL.Query().Get("p")
		if p == "" {
			p = "public_html"
		}
		p = agent.CleanPath(p)
		if d["Files"], err = w.list(c, p); err != nil {
			return err
		}
		d["Path"], d["Crumbs"] = p, crumbs(p)
	case "copias":
		if d["Files"], err = w.list(c, "backups"); err != nil {
			return err
		}
	case "visitas", "erros":
		var s agent.LogStats
		if err = w.ag.Do(c.r.Context(), "log.stats", agent.Req{User: c.acc.Name, Domain: dom}, &s); err != nil {
			return err
		}
		m := 1
		for _, x := range s.Days {
			m = max(m, x.Count)
		}
		d["Stats"], d["Max"] = s, m
	case "dns":
		d["Records"] = a.Zones[dom]
	case "php":
		var i agent.ServerInfo
		if err = w.ag.Do(c.r.Context(), "server.info", agent.Req{}, &i); err != nil {
			return err
		}
		d["PHP"] = i.PHP
	case "seguranca":
		d = w.securityData(c)
	}
	d["A"], d["Domain"] = a, dom
	w.page(c, "c-"+slug, accountTools, slug, "/conta", d)
	return nil
}

type crumb struct{ Name, Path string }

func crumbs(p string) []crumb {
	out := []crumb{{"Início", "."}}
	if p == "." {
		return out
	}
	cur := ""
	for _, s := range strings.Split(p, "/") {
		cur = path.Join(cur, s)
		out = append(out, crumb{s, cur})
	}
	return out
}

func (w *Web) list(c *ctx, p string) ([]agent.FileInfo, error) {
	b, err := w.ag.File(c.r.Context(), c.acc.Name, "list", p, "", nil)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	var l []agent.FileInfo
	return l, json.NewDecoder(b).Decode(&l)
}

func (w *Web) file(c *ctx, op, p, to string, body io.Reader) error {
	b, err := w.ag.File(c.r.Context(), c.acc.Name, op, p, to, body)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, b)
	return b.Close()
}

// quota refuses new data once the account is over its disk limit.
func (w *Web) quota(c *ctx) error {
	p, err := w.db.Package(c.acc.PackageID)
	if err != nil || p.DiskMB < 0 {
		return err
	}
	var u agent.Usage
	if err := w.ag.Do(c.r.Context(), "account.usage", agent.Req{User: c.acc.Name}, &u); err != nil {
		return err
	}
	if u.DiskMB+u.DBMB >= int64(p.DiskMB) {
		return errors.New("espaço em disco esgotado")
	}
	return nil
}

func filesURL(p string) string { return "/conta/ficheiros?p=" + url.QueryEscape(p) }

func (w *Web) download(c *ctx) error {
	p := agent.CleanPath(c.r.URL.Query().Get("p"))
	b, err := w.ag.File(c.r.Context(), c.acc.Name, "get", p, "", nil)
	if err != nil {
		return err
	}
	defer b.Close()
	c.w.Header().Set("Content-Type", "application/octet-stream")
	c.w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(p)}))
	if _, err = io.Copy(c.w, b); err != nil {
		panic(http.ErrAbortHandler)
	}
	return nil
}

const maxEdit = 1 << 20

func (w *Web) editFile(c *ctx) error {
	p := agent.CleanPath(c.r.URL.Query().Get("p"))
	b, err := w.ag.File(c.r.Context(), c.acc.Name, "get", p, "", nil)
	if err != nil {
		return err
	}
	defer b.Close()
	t, err := io.ReadAll(io.LimitReader(b, maxEdit+1))
	if err != nil {
		return err
	}
	if len(t) > maxEdit || !utf8.Valid(t) || strings.ContainsRune(string(t), 0) {
		return errors.New("só é possível editar ficheiros de texto até 1 MB; use Descarregar")
	}
	w.page(c, "c-editar", accountTools, "ficheiros", "/conta", map[string]any{"Path": p, "Dir": path.Dir(p), "Text": string(t)})
	return nil
}

// upload streams: the file never touches the web process' disk or memory.
func (w *Web) upload(c *ctx) error {
	c.r.Body = http.MaxBytesReader(c.w, c.r.Body, 2<<30)
	mr, err := c.r.MultipartReader()
	if err != nil {
		return errForbidden
	}
	dir, ok, n := ".", false, 0
	for {
		pt, e := mr.NextPart()
		if e == io.EOF {
			break
		}
		if e != nil {
			err = errors.New("o envio foi interrompido")
			break
		}
		switch pt.FormName() {
		case "csrf":
			b, _ := io.ReadAll(io.LimitReader(pt, 100))
			ok = string(b) == c.sess.CSRF
			if ok {
				err = w.quota(c)
			}
		case "p":
			b, _ := io.ReadAll(io.LimitReader(pt, 4096))
			dir = agent.CleanPath(string(b))
		case "f":
			if !ok {
				return errForbidden
			}
			if name := path.Base(agent.CleanPath(pt.FileName())); err == nil && name != "." {
				err = w.file(c, "put", path.Join(dir, name), "", pt)
				n++
			}
		}
		if err != nil {
			break
		}
	}
	if !ok {
		return errForbidden
	}
	if err == nil && n == 0 {
		err = errors.New("nenhum ficheiro escolhido")
	}
	return w.done(c, "carregar ficheiros", c.acc.Name, filesURL(dir), strconv.Itoa(n)+" ficheiro(s) carregado(s).", err)
}

func (w *Web) within(c *ctx, what string) error {
	a, err := w.state(c)
	if err != nil {
		return err
	}
	p, err := w.db.Package(c.acc.PackageID)
	if err != nil {
		return err
	}
	used, lim := 0, 0
	switch what {
	case "domínios":
		used, lim = len(a.Domains), p.Domains
	case "bases de dados":
		used, lim = len(a.DBs), p.Databases
	case "caixas de correio":
		used, lim = len(a.Mailboxes), p.Mailboxes
	}
	if lim >= 0 && used >= lim {
		return errors.New("o seu pacote já não permite mais " + what)
	}
	return nil
}

func (w *Web) accountPost(c *ctx) error {
	slug, act := c.r.PathValue("slug"), c.r.PathValue("act")
	if find(accountTools, slug) == nil {
		return errForbidden
	}
	cx, back := c.r.Context(), "/conta/"+slug
	dom := c.form("dominio")
	q := agent.Req{User: c.acc.Name, Domain: dom, Name: c.form("nome"), Password: c.r.PostFormValue("senha"), Value: c.form("valor"), To: c.form("para")}
	q.Index, _ = strconv.Atoi(c.form("i"))
	do := func(what, action, msg string, pre error) error {
		err := pre
		if err == nil {
			err = w.ag.Do(cx, action, q, nil)
		}
		t := c.acc.Name
		if x := q.Name + " " + dom; x != " " {
			t += ": " + strings.TrimSpace(x)
		}
		return w.done(c, what, t, back, msg, err)
	}
	switch slug + "/" + act {
	case "ficheiros/guardar":
		p := agent.CleanPath(c.form("p"))
		err := w.quota(c)
		if err == nil {
			// browsers send CRLF; keep Unix line ends
			err = w.file(c, "put", p, "", strings.NewReader(strings.ReplaceAll(c.r.PostFormValue("texto"), "\r\n", "\n")))
		}
		return w.done(c, "guardar ficheiro", c.acc.Name+": "+p, "/conta/ficheiros/editar?p="+url.QueryEscape(p), "Ficheiro guardado.", err)
	case "ficheiros/pasta", "ficheiros/novo", "ficheiros/apagar", "ficheiros/mudar", "ficheiros/permissoes", "ficheiros/extrair":
		dir := agent.CleanPath(c.form("p"))
		name := c.form("nome")
		var err error
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			err = errors.New("nome inválido")
		}
		full := path.Join(dir, name)
		if err == nil && (act == "pasta" || act == "novo" || act == "extrair") {
			err = w.quota(c)
		}
		if err == nil {
			switch act {
			case "pasta":
				err = w.file(c, "mkdir", full, "", nil)
			case "novo":
				l, e := w.list(c, dir)
				if err = e; e == nil {
					for _, f := range l {
						if f.Name == name {
							err = errors.New("já existe um item com esse nome")
						}
					}
				}
				if err == nil {
					err = w.file(c, "put", full, "", strings.NewReader(""))
				}
			case "apagar":
				err = w.file(c, "rm", full, "", nil)
			case "mudar":
				if to := c.form("para"); to == "" || strings.Contains(to, "/") {
					err = errors.New("nome inválido")
				} else {
					err = w.file(c, "mv", full, path.Join(dir, to), nil)
				}
			case "permissoes":
				err = w.file(c, "chmod", full, c.form("para"), nil)
			case "extrair":
				err = w.file(c, "extract", full, "", nil)
			}
		}
		return w.done(c, act+" ficheiro", c.acc.Name+": "+full, filesURL(dir), "Feito.", err)
	case "copias/criar":
		err := w.quota(c)
		if err == nil {
			err = w.ag.Backup(cx, c.acc.Name)
		}
		return w.done(c, "criar cópia", c.acc.Name, back, "Cópia de segurança criada.", err)
	case "copias/apagar":
		n := path.Base(agent.CleanPath(c.form("nome")))
		return w.done(c, "apagar cópia", c.acc.Name+": "+n, back, "Cópia apagada.", w.file(c, "rm", "backups/"+n, "", nil))
	case "bases/criar":
		return do("criar base", "db.create", "Base de dados criada.", w.within(c, "bases de dados"))
	case "bases/apagar":
		return do("apagar base", "db.drop", "Base de dados apagada.", nil)
	case "bases/utilizador":
		return do("criar utilizador de base", "db.user.create", "Utilizador criado.", nil)
	case "bases/apagar-utilizador":
		return do("apagar utilizador de base", "db.user.drop", "Utilizador apagado.", nil)
	case "bases/permitir", "bases/revogar":
		q.On = act == "permitir"
		return do(act+" acesso à base", "db.grant", "Permissões atualizadas.", nil)
	case "dominios/criar":
		q.Path = agent.CleanPath(c.form("pasta"))
		return do("criar domínio", "domain.add", "Domínio adicionado.", w.within(c, "domínios"))
	case "dominios/remover":
		return do("remover domínio", "domain.remove", "Domínio removido. Os ficheiros foram mantidos.", nil)
	case "dns/criar", "dns/remover":
		back += "?dominio=" + url.QueryEscape(dom)
		q.Record = agent.Record{Name: q.Name, Type: c.form("tipo"), Value: c.r.PostFormValue("valor")}
		q.Record.TTL, _ = strconv.Atoi(c.form("ttl"))
		q.Record.Prio, _ = strconv.Atoi(c.form("prio"))
		if act == "criar" {
			q.Record.Value = c.form("valor")
			return do("criar registo DNS", "dns.add", "Registo criado.", nil)
		}
		return do("remover registo DNS", "dns.remove", "Registo removido.", nil)
	case "correio/criar":
		return do("criar caixa", "mail.create", "Caixa de correio criada.", w.within(c, "caixas de correio"))
	case "correio/senha":
		return do("mudar palavra-passe da caixa", "mail.password", "Palavra-passe alterada.", nil)
	case "correio/remover":
		return do("remover caixa", "mail.remove", "Caixa removida. As mensagens continuam na pasta mail.", nil)
	case "reencaminhar/criar":
		return do("criar reencaminhamento", "forward.add", "Reencaminhamento criado.", nil)
	case "reencaminhar/remover":
		return do("remover reencaminhamento", "forward.remove", "Reencaminhamento removido.", nil)
	case "ssl/proprio":
		return do("certificado próprio", "ssl.self", "Certificado autoassinado instalado.", nil)
	case "ssl/letsencrypt":
		q.On = c.form("www") != ""
		return do("Let's Encrypt", "ssl.letsencrypt", "Certificado instalado.", nil)
	case "php/mudar":
		return do("mudar PHP", "account.php", "Versão de PHP alterada.", nil)
	case "cron/criar":
		return do("criar tarefa", "cron.add", "Tarefa criada.", nil)
	case "cron/remover":
		return do("remover tarefa", "cron.remove", "Tarefa removida.", nil)
	}
	if slug == "seguranca" {
		return w.securityPost(c, act, back)
	}
	return errForbidden
}
