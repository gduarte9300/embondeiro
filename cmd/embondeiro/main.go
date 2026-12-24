// Command embondeiro is the whole panel in one binary:
//
//	embondeiro agente   privileged side (root)
//	embondeiro web      web interface (user "embondeiro")
//	embondeiro iniciar  create or reset the administrator
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"embondeiro/internal/agent"
	"embondeiro/internal/store"
	"embondeiro/internal/web"
)

var version = "0.1.0"

const dataDir = "/var/lib/embondeiro/web"

func main() {
	log.SetFlags(0)
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "agente":
		var g *user.Group
		if g, err = user.LookupGroup("embondeiro"); err == nil {
			gid, _ := strconv.Atoi(g.Gid)
			err = agent.Serve(gid)
		}
	case "web":
		err = serveWeb()
	case "iniciar":
		err = initAdmin()
	case "fileop": // internal: called by the agent, already demoted
		err = agent.FileOp(os.Args[2:])
	case "versao":
		fmt.Println(version)
	default:
		err = errors.New("uso: embondeiro agente | web | iniciar | versao")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func openStore() (*store.Store, error) { return store.Open(filepath.Join(dataDir, "painel.db")) }

func initAdmin() error {
	if os.Getuid() == 0 {
		return errors.New("execute como o utilizador do painel: runuser -u embondeiro -- embondeiro iniciar")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	pass := store.Random(9)
	id, err := s.AddUser(store.User{Name: "admin", Role: store.Admin}, pass)
	if err == nil {
		err = s.AddPackage(store.Package{OwnerID: id, Name: "Básico", DiskMB: 5000, Domains: 5, Databases: 5, Mailboxes: 20})
	} else { // already there: recover the access
		if id, err = s.AdminID(); err == nil {
			err = errors.Join(s.SetPassword(id, pass), s.SetTOTP(id, ""))
			s.EndOthers(id, "")
		}
	}
	if err == nil {
		fmt.Printf("utilizador: admin\npalavra-passe: %s\n", pass)
	}
	return err
}

func serveWeb() error {
	conf, err := agent.LoadConfig()
	if err != nil {
		return err
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	crt, key := filepath.Join(dataDir, "tls.crt"), filepath.Join(dataDir, "tls.key")
	if _, err := os.Stat(crt); err != nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		c, p, err := agent.SelfSignedPEM(k, conf.Hostname)
		if err != nil {
			return err
		}
		if err := errors.Join(os.WriteFile(key, p, 0o600), os.WriteFile(crt, c, 0o644)); err != nil {
			return err
		}
	}
	srv := &http.Server{Addr: conf.Listen, Handler: web.New(s, agent.NewClient(), conf).Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	log.Printf("painel em https://%s%s", conf.Hostname, conf.Listen)
	return srv.ListenAndServeTLS(crt, key)
}
