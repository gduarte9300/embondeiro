package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sample() *Account {
	return &Account{User: "maria", PHP: "8.3", Domains: []Domain{{"a.com", "public_html", "self"}, {"b.com", "public_html/b", ""}},
		Mailboxes: []Mailbox{{"x@a.com", "H"}}, Forwards: []Forward{{"y@a.com", "x@a.com"}, {"y@a.com", "z@c.com"}},
		Crons: []Cron{{"@daily", "true"}}}
}

func TestVhosts(t *testing.T) {
	a := sample()
	s, err := renderVhosts(a, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(s, "server {") != 3 || strings.Contains(s, "[::]") {
		t.Fatalf("vhosts inesperados:\n%s", s)
	}
	a.Suspended = true
	s, _ = renderVhosts(a, false)
	if strings.Contains(s, "fastcgi_pass") || !strings.Contains(s, "return 503") {
		t.Fatal("conta suspensa continua a servir PHP")
	}
}

func TestMail(t *testing.T) {
	ids := func(*Account) (uint32, uint32, error) { return 1001, 1001, nil }
	a := sample()
	m, _ := renderMail([]*Account{a}, ids)
	if m.aliases != "y@a.com x@a.com, z@c.com\n" || !strings.HasPrefix(m.passwd, "x@a.com:H:1001:1001::/home/maria/mail/a.com/x") {
		t.Fatalf("%+v", m)
	}
	a.Suspended = true
	if m, _ = renderMail([]*Account{a}, ids); m.passwd != "" || m.domains != "" {
		t.Fatal("conta suspensa mantém correio")
	}
}

func TestZone(t *testing.T) {
	z := renderZone([]Record{{"@", "TXT", strings.Repeat("a", 300) + `"`, 60, 0}, {"@", "MX", "mail.a.com", 60, 5}}, "srv.net", time.Unix(1, 0))
	if !strings.Contains(z, `" "`) || !strings.Contains(z, `\"`) || !strings.Contains(z, "5 mail.a.com.") {
		t.Fatal(z)
	}
}

func TestDomainFree(t *testing.T) {
	all := []*Account{sample()}
	if domainFree("loja.a.com", "joao", all) == nil {
		t.Fatal("outra conta conseguiu um subdomínio alheio")
	}
	if domainFree("loja.a.com", "maria", all) != nil || domainFree("a.com", "maria", all) == nil {
		t.Fatal("regra errada para a própria conta")
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{"../../etc/passwd": "etc/passwd", "": ".", "/a/../b": "b"} {
		if got := CleanPath(in); got != want {
			t.Errorf("%q -> %q", in, got)
		}
	}
}

func TestMysqlHash(t *testing.T) {
	if mysqlHash("password") != "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19" {
		t.Fatal("hash errado")
	}
}

func TestLogStats(t *testing.T) {
	l := `1.1.1.1 - - [24/Dec/2026:10:00:00 +0000] "GET /a?x=1 HTTP/1.1" 200 100 "-" "ua"` + "\n" +
		`2.2.2.2 - - [24/Dec/2026:11:00:00 +0000] "GET /a HTTP/1.1" 404 50 "-" "ua"` + "\nlixo\n"
	s := parseLog(strings.NewReader(l))
	if s.Hits != 2 || s.Visitors != 2 || s.Bytes != 150 || s.Errors != 1 || s.Pages[0].Name != "/a" || s.Pages[0].Count != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestBackupOfLiveSite(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("fileop recusa correr como root")
	}
	home := t.TempDir()
	log := filepath.Join(home, "vivo.log")
	if err := os.WriteFile(log, make([]byte, 20<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
		defer f.Close()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = f.WriteString("linha\n")
			}
		}
	}()
	err := FileOp([]string{home, "backup", "backups/c.tar.gz"})
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("gzip", "-t", filepath.Join(home, "backups/c.tar.gz")).Run(); err != nil {
		t.Fatal("cópia corrompida")
	}
}
