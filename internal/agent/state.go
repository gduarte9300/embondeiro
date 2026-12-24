// Package agent is the privileged half of Embondeiro. It runs as root, listens
// on a unix socket and exposes a closed list of typed actions. It is the source
// of truth for everything an account owns; the web process only keeps logins.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"embondeiro/internal/valid"
)

const (
	StateDir  = "/etc/embondeiro/accounts"
	MailDir   = "/etc/embondeiro/mail"
	SkelDir   = "/etc/embondeiro/skel" // not /etc/skel: its contents would eat into every customer's quota
	CertDir   = "/etc/embondeiro/certs"
	AcmeDir   = "/var/lib/embondeiro/acme"
	LogDir    = "/var/log/embondeiro"
	ZoneDir   = "/etc/bind/embondeiro"
	NginxDir  = "/etc/nginx/conf.d"
	ConfFile  = "/etc/embondeiro/config.json"
	Socket    = "/run/embondeiro/agent.sock"
	Group     = "embclientes"
	mainRoot  = "public_html"
	backupDir = "backups"
)

type Config struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	Listen   string `json:"listen"`
}

func LoadConfig() (Config, error) {
	c := Config{Listen: ":2087"}
	b, err := os.ReadFile(ConfFile)
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

type Domain struct {
	Name    string `json:"name"`
	DocRoot string `json:"docroot"`
	SSL     string `json:"ssl"` // "", "self" or "le"
}

type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
	Prio  int    `json:"prio"`
}

type Mailbox struct {
	Addr string `json:"addr"`
	Hash string `json:"hash,omitempty"`
}

type Forward struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type Cron struct {
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
}

type Grant struct {
	DB   string `json:"db"`
	User string `json:"user"`
}

// Account is one hosting account; it maps to one Linux user.
type Account struct {
	User      string              `json:"user"`
	Suspended bool                `json:"suspended"`
	PHP       string              `json:"php"`
	Domains   []Domain            `json:"domains"` // Domains[0] is the main one
	Zones     map[string][]Record `json:"zones"`
	DBs       []string            `json:"dbs"`
	DBUsers   []string            `json:"db_users"`
	Grants    []Grant             `json:"grants"`
	Mailboxes []Mailbox           `json:"mailboxes"`
	Forwards  []Forward           `json:"forwards"`
	Crons     []Cron              `json:"crons"`
}

func (a *Account) Home() string { return "/home/" + a.User }

func (a *Account) OwnsDomain(d string) bool { return a.domain(d) != nil }

func (a *Account) domain(d string) *Domain {
	for i := range a.Domains {
		if a.Domains[i].Name == d {
			return &a.Domains[i]
		}
	}
	return nil
}

// ids returns the uid/gid of the account, refusing system users.
func (a *Account) ids() (uid, gid uint32, err error) {
	u, err := user.Lookup(a.User)
	if err != nil {
		return 0, 0, err
	}
	ui, _ := strconv.Atoi(u.Uid)
	gi, _ := strconv.Atoi(u.Gid)
	if ui < 1000 || gi < 1000 || u.HomeDir != a.Home() {
		return 0, 0, errors.New("utilizador do sistema protegido")
	}
	return uint32(ui), uint32(gi), nil
}

// load only finds accounts created by the panel, so no action can ever target
// another Linux user.
func load(name string) (*Account, error) {
	if err := valid.User(name); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(StateDir, name+".json"))
	if err != nil {
		return nil, errors.New("conta não encontrada")
	}
	a := &Account{}
	if err := json.Unmarshal(b, a); err != nil {
		return nil, err
	}
	if a.User != name {
		return nil, errors.New("estado da conta corrompido")
	}
	if a.Zones == nil {
		a.Zones = map[string][]Record{}
	}
	return a, nil
}

func loadAll() ([]*Account, error) {
	files, err := filepath.Glob(filepath.Join(StateDir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []*Account
	for _, f := range files {
		a, err := load(strings.TrimSuffix(filepath.Base(f), ".json"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, a)
	}
	return out, nil
}

func (a *Account) save() error {
	b, err := json.MarshalIndent(a, "", " ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(StateDir, a.User+".json"), b, 0o600)
}

// writeFile replaces a file atomically.
func writeFile(name string, data []byte, mode os.FileMode) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// domainFree fails if d touches a domain of any other account.
func domainFree(d, owner string, all []*Account) error {
	for _, a := range all {
		for _, x := range a.Domains {
			if x.Name == d {
				return errors.New("este domínio já existe no servidor")
			}
			if a.User != owner && valid.Overlaps(x.Name, d) {
				return errors.New("este domínio sobrepõe-se ao de outra conta")
			}
		}
	}
	return nil
}
