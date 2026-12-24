package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"embondeiro/internal/valid"

	"golang.org/x/crypto/bcrypt"
)

// Req carries the arguments of every action. Each action documents, by what it
// reads, which fields it needs.
type Req struct {
	User     string `json:"user"`
	Domain   string `json:"domain,omitempty"`
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
	Value    string `json:"value,omitempty"`
	Path     string `json:"path,omitempty"`
	To       string `json:"to,omitempty"`
	Index    int    `json:"index,omitempty"`
	On       bool   `json:"on,omitempty"`
	Record   Record `json:"record"`
}

type Usage struct {
	DiskMB int64 `json:"disk_mb"`
	DBMB   int64 `json:"db_mb"`
}

type ServerInfo struct {
	Hostname string    `json:"hostname"`
	IP       string    `json:"ip"`
	OS       string    `json:"os"`
	Uptime   string    `json:"uptime"`
	Load     string    `json:"load"`
	CPUs     int       `json:"cpus"`
	MemUsed  int64     `json:"mem_used"` // MB
	MemTotal int64     `json:"mem_total"`
	DiskUsed int64     `json:"disk_used"` // GB
	DiskAll  int64     `json:"disk_all"`
	PHP      []string  `json:"php"`
	Services []Service `json:"services"`
}

type Service struct {
	Name string `json:"name"`
	Desc string `json:"desc"`
	Up   bool   `json:"up"`
}

type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type LogStats struct {
	Hits     int     `json:"hits"`
	Visitors int     `json:"visitors"`
	Errors   int     `json:"errors"`
	Bytes    int64   `json:"bytes"`
	Pages    []Count `json:"pages"`
	Days     []Count `json:"days"`
	ErrorLog string  `json:"error_log"`
}

func services() []Service {
	s := []Service{{"nginx", "Servidor web", false}, {"mariadb", "Bases de dados", false}, {"named", "DNS", false},
		{"postfix", "Envio de correio", false}, {"dovecot", "Leitura de correio", false}, {"cron", "Tarefas agendadas", false}}
	for _, v := range phpVersions() {
		s = append(s, Service{"php" + v + "-fpm", "PHP " + v, false})
	}
	return s
}

type handler func(s *Server, r *Req) (any, error)

// mut wraps the common "load account, change it, apply, save" cycle. The new
// state is saved only if the system accepted it.
func mut(change func(s *Server, a *Account, r *Req) error, apply func(s *Server, a *Account) error) handler {
	return func(s *Server, r *Req) (any, error) {
		a, err := load(r.User)
		if err != nil {
			return nil, err
		}
		if err := change(s, a, r); err != nil {
			return nil, err
		}
		if apply != nil {
			if err := apply(s, a); err != nil {
				return nil, err
			}
		}
		return nil, a.save()
	}
}

func web(_ *Server, a *Account) error  { return applyWeb(a, false) }
func cron(_ *Server, a *Account) error { return applyCron(a) }
func withNew(a *Account) ([]*Account, error) {
	all, err := loadAll()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].User == a.User {
			all[i] = a
			return all, nil
		}
	}
	return append(all, a), nil
}
func dns(s *Server, a *Account) error {
	all, err := withNew(a)
	if err != nil {
		return err
	}
	return applyDNS(all, s.Conf.Hostname)
}
func mail(_ *Server, a *Account) error {
	all, err := withNew(a)
	if err != nil {
		return err
	}
	return applyMail(all)
}
func webDNSMail(s *Server, a *Account) error {
	return errors.Join(web(s, a), dns(s, a), mail(s, a))
}

var actions = map[string]handler{
	"server.info":    func(s *Server, _ *Req) (any, error) { return s.info(), nil },
	"server.service": serviceAction,
	"account.get":    accountGet,
	"account.create": accountCreate,
	"account.delete": accountDelete,
	"account.password": func(_ *Server, r *Req) (any, error) {
		a, err := load(r.User)
		if err != nil {
			return nil, err
		}
		return nil, setPassword(a, r.Password)
	},
	"account.suspend": mut(func(_ *Server, a *Account, r *Req) error { a.Suspended = r.On; return nil }, applySuspend),
	"account.php": mut(func(_ *Server, a *Account, r *Req) error {
		if valid.PHP(r.Value) != nil || !slices.Contains(phpVersions(), r.Value) {
			return errors.New("versão de PHP não instalada")
		}
		a.PHP = r.Value
		return nil
	}, web),
	"account.usage": usage,

	"domain.add":    mut(domainAdd, webDNSMail),
	"domain.remove": mut(domainRemove, webDNSMail),
	"ssl.self": mut(func(_ *Server, a *Account, r *Req) error {
		d := a.domain(r.Domain)
		if d == nil {
			return errNoDomain
		}
		d.SSL = "self"
		return selfSigned(d.Name)
	}, web),
	"ssl.letsencrypt": mut(func(_ *Server, a *Account, r *Req) error {
		d := a.domain(r.Domain)
		if d == nil {
			return errNoDomain
		}
		args := []string{"certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--webroot", "-w", AcmeDir,
			"--cert-name", d.Name, "-d", d.Name, "--expand", "--keep-until-expiring", "--deploy-hook", "nginx -s reload"}
		if r.On {
			args = append(args, "-d", "www."+d.Name)
		}
		if _, err := run("", "certbot", args...); err != nil {
			return fmt.Errorf("o Let's Encrypt recusou o pedido; confirme que o domínio já aponta para este servidor: %w", err)
		}
		d.SSL = "le"
		return nil
	}, web),

	"dns.add": mut(func(_ *Server, a *Account, r *Req) error {
		z, ok := a.Zones[r.Domain]
		if !ok {
			return errNoDomain
		}
		c := r.Record
		if err := valid.Record(c.Name, c.Type, c.Value, c.TTL, c.Prio); err != nil {
			return err
		}
		if len(z) >= 300 {
			return errors.New("limite de 300 registos por domínio")
		}
		a.Zones[r.Domain] = append(z, c)
		return nil
	}, dns),
	"dns.remove": mut(func(_ *Server, a *Account, r *Req) error {
		z := a.Zones[r.Domain]
		// the record comes along so that a stale page cannot delete the wrong one
		if r.Index < 0 || r.Index >= len(z) || z[r.Index] != r.Record {
			return errors.New("o registo mudou entretanto; atualize a página")
		}
		a.Zones[r.Domain] = slices.Delete(z, r.Index, r.Index+1)
		return nil
	}, dns),

	"db.create":      mut(dbCreate, nil),
	"db.drop":        mut(dbDrop, nil),
	"db.user.create": mut(dbUserCreate, nil),
	"db.user.drop":   mut(dbUserDrop, nil),
	"db.grant":       mut(dbGrant, nil),

	"mail.create": mut(func(_ *Server, a *Account, r *Req) error {
		addr := r.Name + "@" + r.Domain
		if err := checkAddr(a, r.Name, r.Domain); err != nil {
			return err
		}
		h, err := mailHash(r.Password)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(a.Mailboxes, func(m Mailbox) bool { return m.Addr == addr }) {
			return errors.New("essa caixa já existe")
		}
		a.Mailboxes = append(a.Mailboxes, Mailbox{addr, h})
		return nil
	}, mail),
	"mail.password": mut(func(_ *Server, a *Account, r *Req) error {
		h, err := mailHash(r.Password)
		if err != nil {
			return err
		}
		for i := range a.Mailboxes {
			if a.Mailboxes[i].Addr == r.Name {
				a.Mailboxes[i].Hash = h
				return nil
			}
		}
		return errors.New("caixa não encontrada")
	}, mail),
	"mail.remove": mut(func(_ *Server, a *Account, r *Req) error {
		n := len(a.Mailboxes)
		a.Mailboxes = slices.DeleteFunc(a.Mailboxes, func(m Mailbox) bool { return m.Addr == r.Name })
		if n == len(a.Mailboxes) {
			return errors.New("caixa não encontrada")
		}
		return nil // messages stay in ~/mail, as the customer's own files
	}, mail),
	"forward.add": mut(func(_ *Server, a *Account, r *Req) error {
		if err := checkAddr(a, r.Name, r.Domain); err != nil {
			return err
		}
		if err := valid.Email(r.To); err != nil {
			return err
		}
		f := Forward{r.Name + "@" + r.Domain, r.To}
		if slices.Contains(a.Forwards, f) {
			return errors.New("esse reencaminhamento já existe")
		}
		a.Forwards = append(a.Forwards, f)
		return nil
	}, mail),
	"forward.remove": mut(func(_ *Server, a *Account, r *Req) error {
		a.Forwards = slices.DeleteFunc(a.Forwards, func(f Forward) bool { return f == Forward{r.Name, r.To} })
		return nil
	}, mail),

	"cron.add": mut(func(_ *Server, a *Account, r *Req) error {
		if err := valid.Cron(r.Name, r.Value); err != nil {
			return err
		}
		if len(a.Crons) >= 50 {
			return errors.New("limite de 50 tarefas")
		}
		a.Crons = append(a.Crons, Cron{r.Name, r.Value})
		return nil
	}, cron),
	"cron.remove": mut(func(_ *Server, a *Account, r *Req) error {
		if r.Index < 0 || r.Index >= len(a.Crons) || a.Crons[r.Index] != (Cron{r.Name, r.Value}) {
			return errors.New("a tarefa mudou entretanto; atualize a página")
		}
		a.Crons = slices.Delete(a.Crons, r.Index, r.Index+1)
		return nil
	}, cron),
	"log.stats": logStats,
}

var errNoDomain = errors.New("domínio não encontrado nesta conta")

var errHostDomain = errors.New("esse domínio pertence ao próprio servidor")

// isHostDomain protects the server's own name: hosting example.com on
// srv.example.com would let a customer answer for the server itself.
func isHostDomain(d, host string) bool { return d == host || strings.HasSuffix(host, "."+d) }

func checkAddr(a *Account, local, domain string) error {
	if err := valid.Local(local); err != nil {
		return err
	}
	if !a.OwnsDomain(domain) {
		return errNoDomain
	}
	return nil
}

func mailHash(pw string) (string, error) {
	if err := valid.Password(pw); err != nil {
		return "", err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 10)
	return "{BLF-CRYPT}" + string(h), err
}

func setPassword(a *Account, pw string) error {
	if err := valid.Password(pw); err != nil {
		return err
	}
	if _, _, err := a.ids(); err != nil {
		return err
	}
	_, err := run(a.User+":"+pw+"\n", "chpasswd")
	return err
}

func accountGet(_ *Server, r *Req) (any, error) {
	a, err := load(r.User)
	if err != nil {
		return nil, err
	}
	for i := range a.Mailboxes {
		a.Mailboxes[i].Hash = "" // never leaves the agent
	}
	return a, nil
}

func accountCreate(s *Server, r *Req) (out any, err error) {
	if err := errors.Join(valid.User(r.User), valid.Domain(r.Domain), valid.Password(r.Password)); err != nil {
		return nil, err
	}
	if _, err := user.Lookup(r.User); err == nil {
		return nil, errors.New("esse nome de utilizador já existe no sistema")
	}
	if _, err := os.Lstat("/home/" + r.User); err == nil {
		return nil, errors.New("já existe uma pasta /home/" + r.User)
	}
	if isHostDomain(r.Domain, s.Conf.Hostname) {
		return nil, errHostDomain
	}
	all, err := loadAll()
	if err != nil {
		return nil, err
	}
	if err := domainFree(r.Domain, "", all); err != nil {
		return nil, err
	}
	php := phpVersions()
	if len(php) == 0 {
		return nil, errors.New("nenhuma versão de PHP-FPM instalada")
	}
	a := &Account{User: r.User, PHP: php[0], Domains: []Domain{{r.Domain, mainRoot, "self"}},
		Zones: map[string][]Record{r.Domain: newZone(r.Domain, s.Conf.IP, s.Conf.Hostname)}}
	if _, err := run("", "useradd", "--create-home", "--skel", SkelDir, "--home-dir", a.Home(), "--user-group", "--groups", Group, "--shell", "/usr/sbin/nologin", r.User); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil { // undo a half-made account
			_ = teardown(s, a)
		}
	}()
	if err = a.save(); err != nil {
		return nil, err
	}
	if err = setPassword(a, r.Password); err != nil {
		return nil, err
	}
	uid, gid, err := a.ids()
	if err != nil {
		return nil, err
	}
	www, err := user.LookupGroup("www-data")
	if err != nil {
		return nil, err
	}
	wg, _ := strconv.Atoi(www.Gid)
	for _, d := range []struct {
		p    string
		gid  int
		mode os.FileMode
	}{{"", wg, 0o710}, {"/" + mainRoot, wg, 0o750}, {"/tmp", int(gid), 0o700}, {"/logs", int(gid), 0o700}, {"/mail", int(gid), 0o700}, {"/" + backupDir, int(gid), 0o700}} {
		p := a.Home() + d.p
		if err = os.MkdirAll(p, d.mode); err == nil {
			err = os.Chown(p, int(uid), d.gid)
		}
		if err == nil {
			err = os.Chmod(p, d.mode)
		}
		if err != nil {
			return nil, err
		}
	}
	index := "<!doctype html>\n<html lang=\"pt\"><meta charset=\"utf-8\"><title>" + r.Domain + "</title>\n<body style=\"font-family:sans-serif;text-align:center;padding-top:15vh\"><h1>" + r.Domain + "</h1><p>Este site acabou de nascer. Substitua o ficheiro <code>public_html/index.html</code>.</p></body></html>\n"
	if err = asUser(context.Background(), a, strings.NewReader(index), nil, "put", mainRoot+"/index.html"); err != nil {
		return nil, err
	}
	if err = selfSigned(r.Domain); err != nil {
		return nil, err
	}
	err = webDNSMail(s, a)
	return nil, err
}

// teardown removes everything an account owns. It carries on after an error,
// so that a partly broken account can still be removed.
func teardown(s *Server, a *Account) error {
	var errs []error
	errs = append(errs, applyWeb(a, true))
	for _, d := range a.DBs {
		_, e := sql("DROP DATABASE IF EXISTS `" + d + "`;")
		errs = append(errs, e)
	}
	for _, u := range a.DBUsers {
		_, e := sql("DROP USER IF EXISTS '" + u + "'@'localhost';")
		errs = append(errs, e)
	}
	if err := os.Remove(filepath.Join(StateDir, a.User+".json")); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	all, err := loadAll()
	if err != nil {
		return err
	}
	errs = append(errs, applyDNS(all, s.Conf.Hostname), applyMail(all))
	for _, d := range a.Domains {
		for _, f := range []string{CertDir + "/" + d.Name + ".crt", CertDir + "/" + d.Name + ".key", LogDir + "/" + d.Name + ".access.log", LogDir + "/" + d.Name + ".error.log"} {
			_ = os.Remove(f)
		}
		if d.SSL == "le" {
			_, _ = run("", "certbot", "delete", "--non-interactive", "--cert-name", d.Name)
		}
	}
	if _, _, err := a.ids(); err == nil { // refuses system users
		_, _ = run("", "crontab", "-u", a.User, "-r")
		_, _ = run("", "pkill", "-KILL", "-u", a.User)
		_, e := run("", "userdel", "--remove", a.User)
		// userdel exits 12 when only the mail spool is missing
		if x := (*exec.ExitError)(nil); e != nil && !(errors.As(e, &x) && x.ExitCode() == 12) {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}

func accountDelete(s *Server, r *Req) (any, error) {
	a, err := load(r.User)
	if err != nil {
		return nil, err
	}
	return nil, teardown(s, a)
}

func applySuspend(s *Server, a *Account) error {
	args := []string{"--unlock", "--expiredate", "", a.User}
	if a.Suspended { // an expired user cannot log in by SFTP nor run cron jobs
		args = []string{"--lock", "--expiredate", "1", a.User}
	}
	if _, err := run("", "usermod", args...); err != nil {
		return err
	}
	lock := "UNLOCK"
	if a.Suspended {
		lock = "LOCK"
	}
	for _, u := range a.DBUsers {
		if _, err := sql("ALTER USER '" + u + "'@'localhost' ACCOUNT " + lock + ";"); err != nil {
			return err
		}
	}
	if a.Suspended {
		defer func() { _, _ = run("", "pkill", "-KILL", "-u", a.User) }()
	}
	return errors.Join(web(s, a), mail(s, a))
}

func domainAdd(s *Server, a *Account, r *Req) error {
	if err := errors.Join(valid.Domain(r.Domain), valid.DocRoot(r.Path)); err != nil {
		return err
	}
	all, err := loadAll()
	if err != nil {
		return err
	}
	if err := domainFree(r.Domain, a.User, all); err != nil {
		return err
	}
	if isHostDomain(r.Domain, s.Conf.Hostname) {
		return errHostDomain
	}
	if r.Path != mainRoot && !strings.HasPrefix(r.Path, mainRoot+"/") {
		return errors.New("a pasta tem de estar dentro de public_html")
	}
	if err := asUser(context.Background(), a, nil, nil, "mkdir", r.Path); err != nil {
		return err
	}
	a.Domains = append(a.Domains, Domain{r.Domain, r.Path, "self"})
	a.Zones[r.Domain] = newZone(r.Domain, s.Conf.IP, s.Conf.Hostname)
	return selfSigned(r.Domain)
}

func domainRemove(_ *Server, a *Account, r *Req) error {
	if !a.OwnsDomain(r.Domain) {
		return errNoDomain
	}
	if a.Domains[0].Name == r.Domain {
		return errors.New("o domínio principal não pode ser removido")
	}
	for _, m := range a.Mailboxes {
		if strings.HasSuffix(m.Addr, "@"+r.Domain) {
			return errors.New("remova primeiro as caixas de correio deste domínio")
		}
	}
	a.Domains = slices.DeleteFunc(a.Domains, func(d Domain) bool { return d.Name == r.Domain })
	a.Forwards = slices.DeleteFunc(a.Forwards, func(f Forward) bool { return strings.HasSuffix(f.From, "@"+r.Domain) })
	delete(a.Zones, r.Domain)
	return nil
}

func dbCreate(_ *Server, a *Account, r *Req) error {
	if err := valid.Suffix(r.Name); err != nil {
		return err
	}
	n := a.User + "_" + r.Name
	if slices.Contains(a.DBs, n) {
		return errors.New("essa base de dados já existe")
	}
	if _, err := sql("CREATE DATABASE `" + n + "` CHARACTER SET utf8mb4;"); err != nil {
		return err
	}
	a.DBs = append(a.DBs, n)
	return nil
}

func dbDrop(_ *Server, a *Account, r *Req) error {
	if !slices.Contains(a.DBs, r.Name) {
		return errors.New("base de dados não encontrada")
	}
	for _, g := range a.Grants {
		if g.DB == r.Name {
			if _, err := sql("REVOKE ALL PRIVILEGES ON " + grantTarget(g.DB) + " FROM '" + g.User + "'@'localhost';"); err != nil {
				return err
			}
		}
	}
	if _, err := sql("DROP DATABASE `" + r.Name + "`;"); err != nil {
		return err
	}
	a.DBs = slices.DeleteFunc(a.DBs, func(d string) bool { return d == r.Name })
	a.Grants = slices.DeleteFunc(a.Grants, func(g Grant) bool { return g.DB == r.Name })
	return nil
}

func dbUserCreate(_ *Server, a *Account, r *Req) error {
	if err := errors.Join(valid.Suffix(r.Name), valid.Password(r.Password)); err != nil {
		return err
	}
	n := a.User + "_" + r.Name
	if slices.Contains(a.DBUsers, n) {
		return errors.New("esse utilizador já existe")
	}
	if _, err := sql("CREATE USER '" + n + "'@'localhost' IDENTIFIED BY PASSWORD '" + mysqlHash(r.Password) + "';"); err != nil {
		return err
	}
	a.DBUsers = append(a.DBUsers, n)
	return nil
}

func dbUserDrop(_ *Server, a *Account, r *Req) error {
	if !slices.Contains(a.DBUsers, r.Name) {
		return errors.New("utilizador não encontrado")
	}
	if _, err := sql("DROP USER '" + r.Name + "'@'localhost';"); err != nil {
		return err
	}
	a.DBUsers = slices.DeleteFunc(a.DBUsers, func(d string) bool { return d == r.Name })
	a.Grants = slices.DeleteFunc(a.Grants, func(g Grant) bool { return g.User == r.Name })
	return nil
}

func dbGrant(_ *Server, a *Account, r *Req) error {
	g := Grant{r.Name, r.To}
	if !slices.Contains(a.DBs, g.DB) || !slices.Contains(a.DBUsers, g.User) {
		return errors.New("base de dados ou utilizador não encontrado")
	}
	if slices.Contains(a.Grants, g) == r.On {
		return nil
	}
	q := "GRANT ALL PRIVILEGES ON " + grantTarget(g.DB) + " TO '" + g.User + "'@'localhost';"
	if !r.On {
		q = "REVOKE ALL PRIVILEGES ON " + grantTarget(g.DB) + " FROM '" + g.User + "'@'localhost';"
	}
	if _, err := sql(q); err != nil {
		return err
	}
	if r.On {
		a.Grants = append(a.Grants, g)
	} else {
		a.Grants = slices.DeleteFunc(a.Grants, func(x Grant) bool { return x == g })
	}
	return nil
}

func serviceAction(_ *Server, r *Req) (any, error) {
	if !slices.ContainsFunc(services(), func(s Service) bool { return s.Name == r.Name }) {
		return nil, errors.New("serviço desconhecido")
	}
	return nil, service(r.Name, "restart")
}

func usage(_ *Server, r *Req) (any, error) {
	a, err := load(r.User)
	if err != nil {
		return nil, err
	}
	var u Usage
	o, err := run("", "du", "-sk", a.Home())
	if err != nil {
		return nil, err
	}
	if f := strings.Fields(o); len(f) > 0 {
		k, _ := strconv.ParseInt(f[0], 10, 64)
		u.DiskMB = (k + 1023) / 1024
	}
	if len(a.DBs) > 0 {
		o, err := sql("SELECT COALESCE(CEIL(SUM(data_length+index_length)/1048576),0) FROM information_schema.tables WHERE table_schema IN ('" + strings.Join(a.DBs, "','") + "');")
		if err != nil {
			return nil, err
		}
		u.DBMB, _ = strconv.ParseInt(strings.TrimSpace(o), 10, 64)
	}
	return u, nil
}

var logRe = regexp.MustCompile(`^(\S+) \S+ \S+ \[(\d+/\w+/\d+)[^\]]*\] "(?:[A-Z]+) (\S+)[^"]*" (\d{3}) (\d+)`)

func parseLog(r io.Reader) LogStats {
	var s LogStats
	ips, pages, days := map[string]int{}, map[string]int{}, map[string]int{}
	var order []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		m := logRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		s.Hits++
		ips[m[1]]++
		p, _, _ := strings.Cut(m[3], "?")
		if len(pages) < 20000 || pages[p] > 0 {
			pages[p]++
		}
		if days[m[2]] == 0 {
			order = append(order, m[2])
		}
		days[m[2]]++
		if m[4] >= "400" {
			s.Errors++
		}
		n, _ := strconv.ParseInt(m[5], 10, 64)
		s.Bytes += n
	}
	s.Visitors = len(ips)
	for p, n := range pages {
		s.Pages = append(s.Pages, Count{p, n})
	}
	sort.Slice(s.Pages, func(i, j int) bool {
		if s.Pages[i].Count != s.Pages[j].Count {
			return s.Pages[i].Count > s.Pages[j].Count
		}
		return s.Pages[i].Name < s.Pages[j].Name
	})
	s.Pages = s.Pages[:min(len(s.Pages), 15)]
	for _, d := range order[max(0, len(order)-14):] {
		s.Days = append(s.Days, Count{d, days[d]})
	}
	return s
}

// lastBytes reads at most n bytes from the end of a file.
func lastBytes(name string, n int64) io.ReadCloser {
	f, err := os.Open(name)
	if err != nil {
		return io.NopCloser(strings.NewReader(""))
	}
	if i, err := f.Stat(); err == nil && i.Size() > n {
		_, _ = f.Seek(-n, io.SeekEnd)
	}
	return f
}

func logStats(_ *Server, r *Req) (any, error) {
	a, err := load(r.User)
	if err != nil {
		return nil, err
	}
	if !a.OwnsDomain(r.Domain) {
		return nil, errNoDomain
	}
	f := lastBytes(filepath.Join(LogDir, r.Domain+".access.log"), 32<<20)
	defer f.Close()
	s := parseLog(f)
	e := lastBytes(filepath.Join(LogDir, r.Domain+".error.log"), 8<<10)
	defer e.Close()
	b, _ := io.ReadAll(e)
	s.ErrorLog = strings.ToValidUTF8(string(b), "?")
	return s, nil
}

func (s *Server) info() ServerInfo {
	i := ServerInfo{Hostname: s.Conf.Hostname, IP: s.Conf.IP, PHP: phpVersions(), Services: services()}
	for n := range i.Services {
		i.Services[n].Up = serviceUp(i.Services[n].Name)
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				i.OS = strings.Trim(v, `"`)
			}
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		sec, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		d := time.Duration(sec) * time.Second
		i.Uptime = fmt.Sprintf("%dd %dh %dm", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		i.Load = strings.Join(strings.Fields(string(b))[:3], "  ")
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		i.CPUs = strings.Count(string(b), "processor\t")
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		m := map[string]int64{}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 1 {
				m[f[0]], _ = strconv.ParseInt(f[1], 10, 64)
			}
		}
		i.MemTotal = m["MemTotal:"] / 1024
		i.MemUsed = (m["MemTotal:"] - m["MemAvailable:"]) / 1024
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/home", &st) == nil {
		bs := int64(st.Bsize)
		i.DiskAll = int64(st.Blocks) * bs >> 30
		i.DiskUsed = int64(st.Blocks-st.Bfree) * bs >> 30
	}
	return i
}

// backup dumps the databases into the home directory and packs everything.
func (s *Server) backup(ctx context.Context, a *Account) (string, error) {
	for _, d := range a.DBs {
		c := exec.CommandContext(ctx, "mariadb-dump", "--single-transaction", "--routines", "--triggers", d)
		out, err := c.StdoutPipe()
		if err != nil {
			return "", err
		}
		if err := c.Start(); err != nil {
			return "", err
		}
		err = asUser(ctx, a, out, nil, "put", backupDir+"/"+d+".sql")
		if err != nil {
			_ = c.Process.Kill()
		}
		if e := c.Wait(); err == nil {
			err = e
		}
		if err != nil {
			return "", fmt.Errorf("cópia da base %s: %w", d, err)
		}
	}
	name := backupDir + "/copia-" + a.User + "-" + time.Now().Format("2006-01-02-150405") + ".tar.gz"
	err := asUser(ctx, a, nil, nil, "backup", name)
	for _, d := range a.DBs {
		_ = asUser(ctx, a, nil, nil, "rm", backupDir+"/"+d+".sql")
	}
	return name, err
}

func toJSON(v any) []byte { b, _ := json.Marshal(v); return b }
