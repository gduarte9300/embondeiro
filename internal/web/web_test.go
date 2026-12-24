package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"embondeiro/internal/agent"
	"embondeiro/internal/store"
)

type fake struct{ calls []string }

func (f *fake) Do(_ context.Context, act string, r agent.Req, out any) error {
	f.calls = append(f.calls, act+":"+r.User)
	var v any
	switch act {
	case "account.get":
		v = agent.Account{User: r.User, PHP: "8.3", Domains: []agent.Domain{{Name: r.User + ".com", DocRoot: "public_html"}}, DBs: []string{"x"}}
	case "account.usage":
		v = agent.Usage{DiskMB: 1}
	default:
		return nil
	}
	b, _ := json.Marshal(v)
	return json.Unmarshal(b, out)
}
func (f *fake) File(_ context.Context, user, op, p, _ string, _ io.Reader) (io.ReadCloser, error) {
	f.calls = append(f.calls, "file."+op+":"+user+":"+p)
	return io.NopCloser(strings.NewReader("[]")), nil
}
func (f *fake) Backup(context.Context, string) error { return errors.New("não usado") }

func (f *fake) called(s string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, s) {
			return true
		}
	}
	return false
}

type client struct {
	t    *testing.T
	h    http.Handler
	tok  string
	csrf string
}

func (c *client) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.AddCookie(&http.Cookie{Name: cookie, Value: c.tok})
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}
func (c *client) post(path string, kv ...string) int {
	f := url.Values{"csrf": {c.csrf}}
	for i := 0; i < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return c.do("POST", path, f).Code
}

func setup(t *testing.T) (*Web, *fake, func(string) *client, map[string]int64) {
	db, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ids := map[string]int64{}
	add := func(u store.User) {
		id, err := db.AddUser(u, "senha-"+u.Name+"-12345")
		if err != nil {
			t.Fatal(err)
		}
		ids[u.Name] = id
	}
	add(store.User{Name: "admin", Role: store.Admin})
	add(store.User{Name: "rui", Role: store.Reseller, MaxAccounts: 1})
	add(store.User{Name: "eva", Role: store.Reseller, MaxAccounts: 5})
	for _, o := range []string{"rui", "eva"} {
		if err := db.AddPackage(store.Package{OwnerID: ids[o], Name: "p", DiskMB: 10, Domains: 5, Databases: 1, Mailboxes: 1}); err != nil {
			t.Fatal(err)
		}
	}
	add(store.User{Name: "cliente1", Role: store.Client, OwnerID: ids["rui"], PackageID: 1, Domain: "cliente1.com"})
	add(store.User{Name: "cliente2", Role: store.Client, OwnerID: ids["eva"], PackageID: 2, Domain: "cliente2.com"})
	f := &fake{}
	w := New(db, f, agent.Config{Hostname: "srv.test", IP: "1.2.3.4"})
	h := w.Handler()
	return w, f, func(n string) *client {
		s, err := db.NewSession(ids[n])
		if err != nil {
			t.Fatal(err)
		}
		return &client{t, h, s.Token, s.CSRF}
	}, ids
}

func TestHierarchy(t *testing.T) {
	_, f, as, ids := setup(t)
	id := func(n string) string { return strconv.FormatInt(ids[n], 10) }
	rui, c1 := as("rui"), as("cliente1")

	for _, act := range []string{"abrir", "suspender", "remover", "pacote"} {
		if code := rui.post("/servidor/contas/"+act, "id", id("cliente2"), "confirmar", "cliente2", "pacote", "1"); code != 404 {
			t.Errorf("revendedor chegou a uma conta alheia (%s): %d", act, code)
		}
	}
	if code := rui.post("/servidor/contas/remover", "id", id("admin"), "confirmar", "admin"); code != 404 {
		t.Errorf("remoção do admin: %d", code)
	}
	for _, p := range []string{"/servidor/revendedores", "/servidor/auditoria", "/servidor/servicos"} {
		if code := rui.do("GET", p, nil).Code; code != 404 {
			t.Errorf("revendedor abriu %s: %d", p, code)
		}
	}
	for _, p := range []string{"/servidor", "/servidor/contas", "/servidor/criar"} {
		if code := c1.do("GET", p, nil).Code; code != 404 {
			t.Errorf("conta abriu %s: %d", p, code)
		}
	}
	if code := c1.post("/servidor/servicos/reiniciar", "nome", "nginx"); code != 404 {
		t.Errorf("conta reiniciou serviço: %d", code)
	}
	if len(f.calls) != 0 {
		t.Fatalf("o agente foi chamado: %v", f.calls)
	}
	if rui.post("/servidor/contas/abrir", "id", id("cliente1")); rui.do("GET", "/conta", nil).Code != 200 || !f.called("account.get:cliente1") {
		t.Fatal("revendedor não abriu a sua própria conta")
	}
	rui.post("/servidor/criar/conta", "nome", "novo", "dominio", "novo.com", "senha", "abcdefghijkl", "pacote", "1")
	if f.called("account.create") {
		t.Fatal("limite de contas do revendedor ignorado")
	}
	as("eva").post("/servidor/criar/conta", "nome", "novo", "dominio", "novo.com", "senha", "abcdefghijkl", "pacote", "1")
	if f.called("account.create") {
		t.Fatal("pacote de outro revendedor aceite")
	}
	as("eva").post("/servidor/criar/conta", "nome", "novo", "dominio", "novo.com", "senha", "abcdefghijkl", "pacote", "2")
	if !f.called("account.create:novo") {
		t.Fatal("criação legítima falhou")
	}
}

func TestLimitsAndCSRF(t *testing.T) {
	_, f, as, _ := setup(t)
	c := as("cliente1")
	c.post("/conta/bases/criar", "nome", "b")
	if f.called("db.create") {
		t.Fatal("limite de bases do pacote ignorado")
	}
	c.csrf = "errado"
	if code := c.post("/conta/cron/criar", "nome", "@daily", "valor", "id"); code != 403 || f.called("cron.add") {
		t.Fatalf("CSRF aceite: %d", code)
	}
}

func TestLogin(t *testing.T) {
	w, _, _, ids := setup(t)
	try := func(pass, code string) *httptest.ResponseRecorder {
		f := url.Values{"nome": {"admin"}, "senha": {pass}, "codigo": {code}}
		r := httptest.NewRequest("POST", "/entrar", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		w.Handler().ServeHTTP(rec, r)
		return rec
	}
	const ok = "senha-admin-12345"
	r := try(ok, "")
	if ck := r.Header().Get("Set-Cookie"); r.Code != 303 || !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "Secure") || !strings.Contains(ck, "SameSite=Strict") {
		t.Fatal(r.Code, ck)
	}
	sec := newSecret()
	_ = w.db.SetTOTP(ids["admin"], sec)
	if try(ok, "").Code != 401 || try(ok, totp(sec, time.Now().Unix()/30)).Code != 303 {
		t.Fatal("segundo passo não respeitado")
	}
	for range maxFails {
		try("errada", "")
	}
	if try(ok, totp(sec, time.Now().Unix()/30)).Code != 429 {
		t.Fatal("sem limite de tentativas")
	}
}

func TestTOTPVector(t *testing.T) { // RFC 6238, T=59s
	if got := totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1); got != "287082" {
		t.Fatal(got)
	}
}

func TestPagesRender(t *testing.T) {
	_, _, as, _ := setup(t)
	for n, base := range map[string]string{"admin": "/servidor", "cliente1": "/conta"} {
		c, nav := as(n), accountTools
		if n == "admin" {
			nav = navFor(store.User{Role: store.Admin})
		}
		for _, g := range append([]Group{{"", []Tool{{Slug: ""}}}}, nav...) {
			for _, x := range g.Tools {
				p := strings.TrimSuffix(base+"/"+x.Slug, "/")
				if r := c.do("GET", p, nil); r.Code != 200 || !strings.Contains(r.Body.String(), "</html>") {
					t.Errorf("%s: %d", p, r.Code)
				}
			}
		}
	}
}
