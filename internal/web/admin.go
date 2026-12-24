package web

import (
	"errors"
	"net/http"
	"strconv"

	"embondeiro/internal/agent"
	"embondeiro/internal/store"
	"embondeiro/internal/valid"
)

func validNew(a, b string) error {
	if a != b {
		return errors.New("as palavras-passe não coincidem")
	}
	return valid.Password(a)
}

func navFor(u store.User) []Group {
	if u.Role == store.Admin {
		return append(append([]Group{}, adminTools...), rootTools...)
	}
	return adminTools
}

func (w *Web) adminHome(c *ctx) error {
	if c.user.Role == store.Client {
		return errForbidden
	}
	accs, err := w.db.Accounts(c.user)
	if err != nil {
		return err
	}
	var info agent.ServerInfo
	e := w.ag.Do(c.r.Context(), "server.info", agent.Req{}, &info)
	susp := 0
	for _, a := range accs {
		if a.Suspended {
			susp++
		}
	}
	w.page(c, "servidor", navFor(c.user), "", "/servidor", map[string]any{"Info": info, "Offline": e != nil, "Total": len(accs), "Susp": susp})
	return nil
}

func (w *Web) adminPage(c *ctx) error {
	slug := c.r.PathValue("slug")
	nav := navFor(c.user)
	if c.user.Role == store.Client || find(nav, slug) == nil {
		return errForbidden
	}
	d := map[string]any{}
	var err error
	switch slug {
	case "contas":
		d["Accounts"], err = w.db.Accounts(c.user)
		if err == nil {
			d["Packages"], err = w.db.Packages(c.user.ID)
		}
	case "criar", "pacotes":
		d["Packages"], err = w.db.Packages(c.user.ID)
	case "revendedores":
		d["Resellers"], err = w.db.Resellers()
	case "servicos":
		var i agent.ServerInfo
		err = w.ag.Do(c.r.Context(), "server.info", agent.Req{}, &i)
		d["Info"] = i
	case "auditoria":
		d["Events"], err = w.db.Audit(200)
	case "seguranca":
		d = w.securityData(c)
	}
	if err != nil {
		return err
	}
	w.page(c, "s-"+slug, nav, slug, "/servidor", d)
	return nil
}

func (w *Web) adminPost(c *ctx) error {
	slug, act := c.r.PathValue("slug"), c.r.PathValue("act")
	if c.user.Role == store.Client || find(navFor(c.user), slug) == nil {
		return errForbidden
	}
	back, cx := "/servidor/"+slug, c.r.Context()
	switch slug + "/" + act {
	case "criar/conta":
		name, dom := c.form("nome"), c.form("dominio")
		err := w.createAccount(c, name, dom)
		to := back
		if err == nil {
			to = "/servidor/contas"
		}
		return w.done(c, "criar conta", name, to, "Conta "+name+" criada.", err)
	case "contas/abrir", "contas/suspender", "contas/reativar", "contas/pacote", "contas/remover":
		id, _ := strconv.ParseInt(c.form("id"), 10, 64)
		acc, err := w.db.User(id)
		if err != nil {
			return err
		}
		if !canManage(c.user, acc) {
			return errForbidden
		}
		switch act {
		case "abrir":
			if err := w.db.ActAs(c.sess.Token, acc.ID); err != nil {
				return err
			}
			w.db.Log(c.user.Name, ip(c.r), "abrir conta", acc.Name, true)
			http.Redirect(c.w, c.r, "/conta", 303)
			return nil
		case "suspender", "reativar":
			on := act == "suspender"
			err := w.ag.Do(cx, "account.suspend", agent.Req{User: acc.Name, On: on}, nil)
			if err == nil {
				err = w.db.SetSuspended(acc.ID, on)
			}
			return w.done(c, act+" conta", acc.Name, back, "Alteração aplicada a "+acc.Name+".", err)
		case "pacote":
			p, err := w.ownPackage(c)
			if err == nil {
				err = w.db.SetPackage(acc.ID, p.ID)
			}
			return w.done(c, "mudar pacote", acc.Name, back, "Pacote alterado.", err)
		case "remover":
			if c.form("confirmar") != acc.Name {
				return w.done(c, "remover conta", acc.Name, back, "", errors.New("escreva o nome da conta para confirmar a remoção"))
			}
			err := w.ag.Do(cx, "account.delete", agent.Req{User: acc.Name}, nil)
			if err == nil || err.Error() == "conta não encontrada" {
				err = w.db.DeleteUser(acc.ID)
			}
			return w.done(c, "remover conta", acc.Name, back, "Conta "+acc.Name+" removida.", err)
		}
	case "pacotes/criar":
		p := store.Package{OwnerID: c.user.ID, Name: c.form("nome")}
		var err error
		if p.Name == "" || len(p.Name) > 40 {
			err = errors.New("dê um nome ao pacote")
		}
		for _, f := range []struct {
			k string
			v *int
		}{{"disco", &p.DiskMB}, {"dominios", &p.Domains}, {"bases", &p.Databases}, {"caixas", &p.Mailboxes}} {
			n, e := strconv.Atoi(c.form(f.k))
			if e != nil || n < -1 || n > 100_000_000 {
				err = errors.New("os limites são números; use -1 para ilimitado")
			}
			*f.v = n
		}
		if err == nil && p.Domains == 0 {
			err = errors.New("um pacote precisa de pelo menos 1 domínio")
		}
		if err == nil {
			err = w.db.AddPackage(p)
		}
		return w.done(c, "criar pacote", p.Name, back, "Pacote criado.", err)
	case "pacotes/remover":
		p, err := w.ownPackage(c)
		if err == nil {
			err = w.db.DeletePackage(p.ID)
		}
		return w.done(c, "remover pacote", p.Name, back, "Pacote removido.", err)
	case "revendedores/criar":
		n, e := strconv.Atoi(c.form("max"))
		name, pass := c.form("nome"), c.r.PostFormValue("senha")
		err := errors.Join(valid.User(name), valid.Password(pass))
		if err == nil && (e != nil || n < 1) {
			err = errors.New("indique quantas contas pode criar")
		}
		if err == nil {
			_, err = w.db.AddUser(store.User{Name: name, Role: store.Reseller, Email: c.form("email"), OwnerID: c.user.ID, MaxAccounts: n}, pass)
		}
		return w.done(c, "criar revendedor", name, back, "Revendedor criado.", err)
	case "revendedores/suspender", "revendedores/reativar", "revendedores/remover":
		id, _ := strconv.ParseInt(c.form("id"), 10, 64)
		u, err := w.db.User(id)
		if err != nil {
			return err
		}
		if u.Role != store.Reseller {
			return errForbidden
		}
		if act == "remover" {
			var l []store.User
			if l, err = w.db.Accounts(u); err == nil && len(l) > 0 {
				err = errors.New("remova primeiro as contas deste revendedor")
			}
			if err == nil {
				err = w.db.DeleteUser(id)
			}
		} else {
			err = w.db.SetSuspended(id, act == "suspender")
		}
		return w.done(c, act+" revendedor", u.Name, back, "Alteração aplicada.", err)
	case "servicos/reiniciar":
		n := c.form("nome")
		return w.done(c, "reiniciar serviço", n, back, "Serviço "+n+" reiniciado.", w.ag.Do(cx, "server.service", agent.Req{Name: n}, nil))
	}
	if slug == "seguranca" {
		return w.securityPost(c, act, back)
	}
	return errForbidden
}

func (w *Web) ownPackage(c *ctx) (store.Package, error) {
	id, _ := strconv.ParseInt(c.form("pacote"), 10, 64)
	p, err := w.db.Package(id)
	if err == nil && p.OwnerID != c.user.ID {
		return store.Package{}, errors.New("pacote não encontrado")
	}
	return p, err
}

func (w *Web) createAccount(c *ctx, name, dom string) error {
	pass := c.r.PostFormValue("senha")
	if err := errors.Join(valid.User(name), valid.Domain(dom), valid.Password(pass)); err != nil {
		return err
	}
	p, err := w.ownPackage(c)
	if err != nil {
		return err
	}
	if c.user.Role == store.Reseller {
		l, err := w.db.Accounts(c.user)
		if err != nil {
			return err
		}
		if len(l) >= c.user.MaxAccounts {
			return errors.New("atingiu o número máximo de contas")
		}
	}
	id, err := w.db.AddUser(store.User{Name: name, Role: store.Client, Email: c.form("email"), OwnerID: c.user.ID, PackageID: p.ID, Domain: dom}, pass)
	if err != nil {
		return err
	}
	if err := w.ag.Do(c.r.Context(), "account.create", agent.Req{User: name, Domain: dom, Password: pass}, nil); err != nil {
		_ = w.db.DeleteUser(id)
		return err
	}
	return nil
}
