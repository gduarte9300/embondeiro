package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// run executes a program directly (never through a shell).
func run(stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return string(out), fmt.Errorf("%s: %w: %s", filepath.Base(name), err, msg)
	}
	return string(out), nil
}

func hasSystemd() bool { _, err := os.Stat("/run/systemd/system"); return err == nil }

func service(name, verb string) error {
	var err error
	if hasSystemd() {
		if verb == "reload" {
			verb = "reload-or-restart"
		}
		_, err = run("", "systemctl", verb, name)
	} else {
		_, err = run("", "service", name, verb)
	}
	return err
}

func serviceUp(name string) bool {
	if hasSystemd() {
		_, err := run("", "systemctl", "is-active", "--quiet", name)
		return err == nil
	}
	_, err := run("", "service", name, "status")
	return err == nil
}

func phpVersions() []string {
	dirs, _ := filepath.Glob("/etc/php/*/fpm/pool.d")
	var out []string
	for _, d := range dirs {
		out = append(out, strings.Split(d, "/")[3])
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

func hasIPv6() bool {
	b, err := os.ReadFile("/proc/net/if_inet6")
	return err == nil && len(b) > 0
}

// swap writes (or removes, if data is nil) a config file, runs the checker, and
// restores the old file if the checker rejects it. One bad account must never
// take the others down.
func swap(file string, data []byte, check func() error) error {
	old, rerr := os.ReadFile(file)
	if data == nil {
		if rerr != nil {
			return nil
		}
		if err := os.Remove(file); err != nil {
			return err
		}
	} else if err := writeFile(file, data, 0o644); err != nil {
		return err
	}
	if err := check(); err != nil {
		if rerr == nil {
			_ = writeFile(file, old, 0o644)
		} else {
			_ = os.Remove(file)
		}
		return err
	}
	return nil
}

func applyWeb(a *Account, remove bool) error {
	changed := map[string]bool{}
	for _, v := range phpVersions() {
		file := fmt.Sprintf("/etc/php/%s/fpm/pool.d/emb-%s.conf", v, a.User)
		var data []byte
		if v == a.PHP && !a.Suspended && !remove {
			data = []byte(renderPool(a))
		}
		old, _ := os.ReadFile(file)
		if bytes.Equal(old, data) {
			continue
		}
		if err := swap(file, data, func() error { _, err := run("", "php-fpm"+v, "-t"); return err }); err != nil {
			return err
		}
		changed[v] = true
	}
	// drop the old pool first, so that two versions never fight for the socket
	for v := range changed {
		if v != a.PHP {
			if err := service("php"+v+"-fpm", "reload"); err != nil {
				return err
			}
		}
	}
	if changed[a.PHP] {
		if err := service("php"+a.PHP+"-fpm", "reload"); err != nil {
			return err
		}
	}
	var conf []byte
	if !remove {
		s, err := renderVhosts(a, hasIPv6())
		if err != nil {
			return err
		}
		conf = []byte(s)
	}
	if err := swap(filepath.Join(NginxDir, "emb-"+a.User+".conf"), conf, func() error { _, err := run("", "nginx", "-t"); return err }); err != nil {
		return err
	}
	return service("nginx", "reload")
}

func applyDNS(all []*Account, host string) error {
	var idx strings.Builder
	want := map[string]bool{}
	for _, a := range all {
		for _, d := range a.Domains {
			recs, ok := a.Zones[d.Name]
			if !ok {
				continue
			}
			f := filepath.Join(ZoneDir, d.Name+".zone")
			want[f] = true
			old, _ := os.ReadFile(f)
			txt := renderZone(recs, host, time.Now())
			if tail(string(old)) != tail(txt) {
				if err := swap(f, []byte(txt), func() error { _, err := run("", "named-checkzone", d.Name, f); return err }); err != nil {
					return err
				}
			}
			fmt.Fprintf(&idx, "zone %q { type master; file %q; };\n", d.Name, f)
		}
	}
	if err := swap(filepath.Join(ZoneDir, "zones.conf"), []byte(idx.String()), func() error { _, err := run("", "named-checkconf"); return err }); err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(ZoneDir, "*.zone"))
	for _, f := range files {
		if !want[f] {
			_ = os.Remove(f)
		}
	}
	return service("named", "reload")
}

// tail drops the SOA lines, whose serial always changes.
func tail(z string) string {
	p := strings.SplitN(z, "\n", 3)
	if len(p) < 3 {
		return ""
	}
	return p[2]
}

func applyMail(all []*Account) error {
	m, err := renderMail(all, (*Account).ids)
	if err != nil {
		return err
	}
	for n, s := range map[string]string{"domains": m.domains, "mailboxes": m.mailboxes, "aliases": m.aliases} {
		if err := writeFile(filepath.Join(MailDir, n), []byte(s), 0o644); err != nil {
			return err
		}
	}
	pw := filepath.Join(MailDir, "passwd")
	if err := writeFile(pw, []byte(m.passwd), 0o600); err != nil {
		return err
	}
	if _, err := run("", "chown", "root:dovecot", pw); err != nil {
		return err
	}
	if err := os.Chmod(pw, 0o640); err != nil {
		return err
	}
	return service("postfix", "reload")
}

func applyCron(a *Account) error {
	_, err := run(renderCrontab(a), "crontab", "-u", a.User, "-")
	return err
}

func sql(q string) (string, error) { return run(q, "mariadb", "--batch", "--skip-column-names") }

// mysqlHash returns the mysql_native_password hash, so that a password never
// becomes part of an SQL text.
func mysqlHash(pw string) string {
	a := sha1.Sum([]byte(pw))
	b := sha1.Sum(a[:])
	return "*" + strings.ToUpper(hex.EncodeToString(b[:]))
}

func grantTarget(db string) string { return "`" + strings.ReplaceAll(db, "_", `\_`) + "`.*" }

func selfSigned(domain string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	crt, k, err := SelfSignedPEM(key, domain)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(CertDir, domain+".key"), k, 0o600); err != nil {
		return err
	}
	return writeFile(filepath.Join(CertDir, domain+".crt"), crt, 0o644)
}

func SelfSignedPEM(key *ecdsa.PrivateKey, domain string) (crt, k []byte, err error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: domain}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(2, 0, 0), DNSNames: []string{domain, "www." + domain}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), nil
}

// asUser runs this same binary's "fileop" command with the account's uid, so
// the kernel itself enforces what the customer can touch.
func asUser(ctx context.Context, a *Account, in io.Reader, out io.Writer, args ...string) error {
	uid, gid, err := a.ids()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.CommandContext(ctx, self, append([]string{"fileop", a.Home()}, args...)...)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + a.Home(), "LANG=C.UTF-8"}
	c.Dir = "/"
	c.Stdin, c.Stdout = in, out
	var e bytes.Buffer
	c.Stderr = &e
	if err := c.Run(); err != nil {
		if m := strings.TrimSpace(e.String()); m != "" {
			return errors.New(m)
		}
		return err
	}
	return nil
}
