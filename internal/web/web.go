// Package web is the unprivileged half: logins, permissions, limits and HTML.
package web

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"embondeiro/internal/agent"
	"embondeiro/internal/store"
)

//go:embed templates static
var assets embed.FS

// Agent is what the web process needs from the privileged side.
type Agent interface {
	Do(ctx context.Context, action string, r agent.Req, out any) error
	File(ctx context.Context, user, op, path, to string, body io.Reader) (io.ReadCloser, error)
	Backup(ctx context.Context, user string) error
}

type Web struct {
	db      *store.Store
	ag      Agent
	conf    agent.Config
	tpl     *template.Template
	mu      sync.Mutex
	flash   map[string]flash
	pending map[int64]string // TOTP secrets waiting for confirmation
	fails   map[string][]time.Time
}

type flash struct {
	Msg string
	Bad bool
}

const cookie = "__Host-embondeiro"

func New(db *store.Store, ag Agent, conf agent.Config) *Web {
	w := &Web{db: db, ag: ag, conf: conf, flash: map[string]flash{}, pending: map[int64]string{}, fails: map[string][]time.Time{}}
	w.tpl = template.Must(template.New("").Funcs(template.FuncMap{
		"icon": icon,
		"q":    url.QueryEscape,
		"limit": func(n int) string {
			if n < 0 {
				return "∞"
			}
			return fmt.Sprint(n)
		},
		"size": size,
		"date": func(t time.Time) string { return t.Format("2006-01-02 15:04") },
		"pct":  func(a, b int64) int64 { return a * 100 / max(b, 1) },
		"i64":  func(n int) int64 { return int64(n) },
	}).ParseFS(assets, "templates/*.html"))
	return w
}

func size(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB"} {
		if f < 1024 {
			return strings.Replace(fmt.Sprintf("%.4g %s", f, u), ".", ",", 1)
		}
		f /= 1024
	}
	return strings.Replace(fmt.Sprintf("%.1f GB", f), ".", ",", 1)
}

// ctx is one authenticated request.
type ctx struct {
	w    http.ResponseWriter
	r    *http.Request
	sess store.Session
	user store.User // who logged in
	acc  store.User // the account being managed, if any
}

func (c *ctx) form(k string) string { return strings.TrimSpace(c.r.PostFormValue(k)) }

// canManage is the hierarchy: root manages everyone, a reseller only what
// they created, an account only itself.
func canManage(u, acc store.User) bool {
	if acc.Role != store.Client {
		return false
	}
	switch u.Role {
	case store.Admin:
		return true
	case store.Reseller:
		return acc.OwnerID == u.ID
	}
	return u.ID == acc.ID
}

func (w *Web) Handler() http.Handler {
	m := http.NewServeMux()
	m.Handle("GET /static/", http.FileServerFS(assets))
	m.HandleFunc("GET /entrar", func(rw http.ResponseWriter, r *http.Request) {
		w.render(rw, 200, "entrar", map[string]any{"Conf": w.conf})
	})
	m.HandleFunc("POST /entrar", w.login)
	m.HandleFunc("GET /{$}", w.auth(func(c *ctx) error { http.Redirect(c.w, c.r, w.homeOf(c.user), 303); return nil }))
	m.HandleFunc("POST /sair", w.auth(func(c *ctx) error {
		w.db.EndSession(c.sess.Token)
		http.SetCookie(c.w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
		http.Redirect(c.w, c.r, "/entrar", 303)
		return nil
	}))
	m.HandleFunc("GET /servidor", w.auth(w.adminHome))
	m.HandleFunc("GET /servidor/{slug}", w.auth(w.adminPage))
	m.HandleFunc("POST /servidor/{slug}/{act}", w.auth(w.adminPost))
	m.HandleFunc("GET /conta", w.auth(w.withAccount(w.accountHome)))
	m.HandleFunc("GET /conta/{slug}", w.auth(w.withAccount(w.accountPage)))
	m.HandleFunc("GET /conta/ficheiros/descarregar", w.auth(w.withAccount(w.download)))
	m.HandleFunc("GET /conta/ficheiros/editar", w.auth(w.withAccount(w.editFile)))
	m.HandleFunc("POST /conta/ficheiros/carregar", w.authUpload(w.withAccount(w.upload)))
	m.HandleFunc("POST /conta/{slug}/{act}", w.auth(w.withAccount(w.accountPost)))
	return headers(m)
}

func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := w.Header()
		k.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		k.Set("X-Content-Type-Options", "nosniff")
		k.Set("Referrer-Policy", "same-origin")
		k.Set("Strict-Transport-Security", "max-age=31536000")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			k.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

func (w *Web) homeOf(u store.User) string {
	if u.Role == store.Client {
		return "/conta"
	}
	return "/servidor"
}

func (w *Web) render(rw http.ResponseWriter, code int, name string, data any) {
	var b bytes.Buffer
	if err := w.tpl.ExecuteTemplate(&b, name, data); err != nil {
		log.Print(err)
		http.Error(rw, "erro ao gerar a página", 500)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(code)
	_, _ = b.WriteTo(rw)
}

func ip(r *http.Request) string { h, _, _ := net.SplitHostPort(r.RemoteAddr); return h }

const window, maxFails = 15 * time.Minute, 8

// throttled counts recent failures; note=true records one more.
func (w *Web) throttled(note bool, keys ...string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.fails) > 50000 {
		clear(w.fails)
	}
	hit := false
	for _, k := range keys {
		var keep []time.Time
		for _, t := range w.fails[k] {
			if time.Since(t) < window {
				keep = append(keep, t)
			}
		}
		if note {
			keep = append(keep, time.Now())
		}
		if len(keep) == 0 {
			delete(w.fails, k)
		} else {
			w.fails[k] = keep
		}
		hit = hit || len(keep) >= maxFails
	}
	return hit
}

func (w *Web) login(rw http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(rw, r.Body, 1<<16)
	name, pass := strings.TrimSpace(r.PostFormValue("nome")), r.PostFormValue("senha")
	// ip+name, so that an attacker elsewhere cannot lock the real owner out
	keys := []string{"ip:" + ip(r), "u:" + ip(r) + ":" + name}
	page := map[string]any{"Conf": w.conf, "Nome": name}
	if w.throttled(false, keys...) {
		page["Erro"] = "Demasiadas tentativas. Aguarde 15 minutos."
		w.render(rw, 429, "entrar", page)
		return
	}
	u, err := w.db.Login(name, pass)
	if err == nil && u.Suspended {
		err = errors.New("conta suspensa; contacte o seu fornecedor")
	}
	if err == nil && u.TOTP != "" && !checkTOTP(u.TOTP, r.PostFormValue("codigo"), time.Now()) {
		page["Codigo"] = true
		err = errors.New("introduza o código de 6 dígitos da sua aplicação")
	}
	if err != nil {
		w.throttled(true, keys...)
		w.db.Log(name, ip(r), "entrar", "", false)
		page["Erro"] = err.Error()
		w.render(rw, 401, "entrar", page)
		return
	}
	s, err := w.db.NewSession(u.ID)
	if err != nil {
		http.Error(rw, "erro interno", 500)
		return
	}
	w.db.Log(u.Name, ip(r), "entrar", "", true)
	http.SetCookie(rw, &http.Cookie{Name: cookie, Value: s.Token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(rw, r, w.homeOf(u), 303)
}

type hf func(c *ctx) error

func (w *Web) session(rw http.ResponseWriter, r *http.Request) *ctx {
	ck, err := r.Cookie(cookie)
	if err == nil {
		if s, err := w.db.Session(ck.Value); err == nil {
			if u, err := w.db.User(s.UserID); err == nil && !u.Suspended {
				return &ctx{w: rw, r: r, sess: s, user: u}
			}
		}
	}
	http.Redirect(rw, r, "/entrar", 303)
	return nil
}

func (w *Web) auth(h hf) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		c := w.session(rw, r)
		if c == nil {
			return
		}
		if r.Method == "POST" {
			r.Body = http.MaxBytesReader(rw, r.Body, 4<<20)
			if err := r.ParseForm(); err != nil || r.PostFormValue("csrf") != c.sess.CSRF {
				http.Error(rw, "Pedido recusado. Volte atrás e atualize a página.", 403)
				return
			}
		}
		w.finish(c, h(c))
	}
}

// authUpload leaves the body alone; upload checks the CSRF field as it streams.
func (w *Web) authUpload(h hf) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if c := w.session(rw, r); c != nil {
			w.finish(c, h(c))
		}
	}
}

var errForbidden = errors.New("sem permissão")

func (w *Web) finish(c *ctx, err error) {
	if err == nil {
		return
	}
	code := 500
	if errors.Is(err, errForbidden) || errors.Is(err, store.ErrNotFound) {
		code = 404
	}
	w.render(c.w, code, "erro", map[string]any{"Erro": err.Error(), "Home": w.homeOf(c.user)})
}

func (w *Web) withAccount(h hf) hf {
	return func(c *ctx) error {
		id := c.sess.ActAs
		if c.user.Role == store.Client {
			id = c.user.ID
		}
		if id == 0 {
			http.Redirect(c.w, c.r, "/servidor/contas", 303)
			return nil
		}
		acc, err := w.db.User(id)
		if err != nil {
			return err
		}
		if !canManage(c.user, acc) { // checked on every request
			return errForbidden
		}
		c.acc = acc
		return h(c)
	}
}

// done ends a POST: audit, message, redirect.
func (w *Web) done(c *ctx, what, target, to, msg string, err error) error {
	w.db.Log(c.user.Name, ip(c.r), what, target, err == nil)
	f := flash{Msg: msg}
	if err != nil {
		f = flash{err.Error(), true}
	}
	w.mu.Lock()
	w.flash[c.sess.CSRF] = f
	w.mu.Unlock()
	http.Redirect(c.w, c.r, to, 303)
	return nil
}

func (w *Web) page(c *ctx, name string, nav []Group, slug, base string, data map[string]any) {
	w.mu.Lock()
	f, ok := w.flash[c.sess.CSRF]
	delete(w.flash, c.sess.CSRF)
	w.mu.Unlock()
	if ok {
		data["Flash"] = f
	}
	data["Conf"], data["User"], data["Acc"], data["CSRF"] = w.conf, c.user, c.acc, c.sess.CSRF
	data["Nav"], data["Slug"], data["Base"] = nav, slug, base
	data["Tool"] = find(nav, slug)
	w.render(c.w, 200, name, data)
}

// security is shared by both interfaces.
func (w *Web) securityPost(c *ctx, act, back string) error {
	switch act {
	case "senha":
		pass := c.r.PostFormValue("nova")
		err := validNew(pass, c.r.PostFormValue("repetir"))
		target := c.user
		if c.acc.ID != 0 {
			target = c.acc
		}
		if err == nil && target.ID == c.user.ID {
			if _, e := w.db.Login(c.user.Name, c.r.PostFormValue("atual")); e != nil {
				err = errors.New("a palavra-passe atual está errada")
			}
		}
		if err == nil && target.Role == store.Client {
			err = w.ag.Do(c.r.Context(), "account.password", agent.Req{User: target.Name, Password: pass}, nil)
		}
		if err == nil {
			err = w.db.SetPassword(target.ID, pass)
			w.db.EndOthers(target.ID, c.sess.Token)
		}
		return w.done(c, "mudar palavra-passe", target.Name, back, "Palavra-passe alterada.", err)
	case "2fa-ativar":
		w.mu.Lock()
		sec := w.pending[c.user.ID]
		w.mu.Unlock()
		if sec == "" || !checkTOTP(sec, c.form("codigo"), time.Now()) {
			return w.done(c, "ativar 2 passos", "", back, "", errors.New("código errado; tente de novo"))
		}
		return w.done(c, "ativar 2 passos", "", back, "Verificação em dois passos ativada.", w.db.SetTOTP(c.user.ID, sec))
	case "2fa-desativar":
		_, err := w.db.Login(c.user.Name, c.r.PostFormValue("atual"))
		if err == nil {
			err = w.db.SetTOTP(c.user.ID, "")
		}
		return w.done(c, "desativar 2 passos", "", back, "Verificação em dois passos desativada.", err)
	}
	return errForbidden
}

func (w *Web) securityData(c *ctx) map[string]any {
	sec := newSecret()
	w.mu.Lock()
	if old := w.pending[c.user.ID]; old != "" {
		sec = old
	}
	w.pending[c.user.ID] = sec
	w.mu.Unlock()
	return map[string]any{"Secret": sec, "Own": c.acc.ID == 0 || c.acc.ID == c.user.ID}
}
