// Package valid holds the input rules shared by the web process and the agent.
// The agent always re-checks: it never trusts what the web process sends.
package valid

import (
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var (
	userRe    = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
	labelRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	suffixRe  = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	localRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	docrootRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	phpRe     = regexp.MustCompile(`^[0-9]\.[0-9]$`)
	cronRe    = regexp.MustCompile(`^(@(hourly|daily|weekly|monthly)|[0-9*,/-]+( [0-9*,/-]+){4})$`)
	recNameRe = regexp.MustCompile(`^(@|\*|(\*\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)*)$`)
	caaRe     = regexp.MustCompile(`^(0|128) (issue|issuewild|iodef) "[A-Za-z0-9.:/@;=_ -]*"$`)
)

var reserved = map[string]bool{"root": true, "admin": true, "mysql": true, "mariadb": true, "www": true, "mail": true,
	"nginx": true, "postfix": true, "dovecot": true, "bind": true, "embondeiro": true, "test": true, "sys": true, "information": true, "performance": true}

func User(s string) error {
	if !userRe.MatchString(s) || reserved[s] {
		return errors.New("nome de utilizador inválido: 2 a 16 letras minúsculas ou números, a começar por letra, e não reservado")
	}
	return nil
}

func Domain(s string) error {
	parts := strings.Split(s, ".")
	if len(s) > 253 || len(parts) < 2 {
		return errors.New("domínio inválido")
	}
	for _, p := range parts {
		if !labelRe.MatchString(p) {
			return errors.New("domínio inválido")
		}
	}
	if _, err := strconv.Atoi(parts[len(parts)-1]); err == nil {
		return errors.New("domínio inválido")
	}
	return nil
}

func Password(s string) error {
	if len(s) < 10 || len(s) > 72 {
		return errors.New("a palavra-passe deve ter entre 10 e 72 caracteres")
	}
	return printable(s)
}

func printable(s string) error {
	for _, r := range s {
		if r < 32 || r == 127 {
			return errors.New("caracteres de controlo não são permitidos")
		}
	}
	return nil
}

func Suffix(s string) error {
	if !suffixRe.MatchString(s) {
		return errors.New("nome inválido: use letras minúsculas, números e _")
	}
	return nil
}

func Local(s string) error {
	if !localRe.MatchString(s) || strings.Contains(s, "..") {
		return errors.New("endereço de correio inválido")
	}
	return nil
}

func Email(s string) error {
	l, d, ok := strings.Cut(s, "@")
	if !ok || Local(l) != nil || Domain(d) != nil {
		return errors.New("endereço de correio inválido")
	}
	return nil
}

func DocRoot(s string) error {
	if len(s) > 200 || !docrootRe.MatchString(s) || path.Clean(s) != s {
		return errors.New("pasta inválida")
	}
	return nil
}

func PHP(s string) error {
	if !phpRe.MatchString(s) {
		return errors.New("versão de PHP inválida")
	}
	return nil
}

func Cron(schedule, cmd string) error {
	if !cronRe.MatchString(schedule) {
		return errors.New("horário inválido: use 5 campos (ex.: */5 * * * *) ou @daily")
	}
	if cmd == "" || len(cmd) > 500 {
		return errors.New("comando vazio ou demasiado longo")
	}
	return printable(cmd)
}

// Record checks one DNS record. value is written to a zone file, so every
// type has a closed grammar.
func Record(name, typ, value string, ttl, prio int) error {
	if len(name) > 200 || !recNameRe.MatchString(name) {
		return errors.New("nome do registo inválido (use @ para o próprio domínio)")
	}
	if ttl < 60 || ttl > 604800 {
		return errors.New("TTL deve estar entre 60 e 604800")
	}
	host := func(v string) error { return Domain(strings.TrimSuffix(v, ".")) }
	ip := net.ParseIP(value)
	switch typ {
	case "A":
		if ip == nil || ip.To4() == nil || strings.Contains(value, ":") {
			return errors.New("IPv4 inválido")
		}
	case "AAAA":
		if ip == nil || !strings.Contains(value, ":") || strings.Contains(value, "%") {
			return errors.New("IPv6 inválido")
		}
	case "CNAME", "NS":
		if typ == "CNAME" && name == "@" {
			return errors.New("CNAME não é permitido na raiz do domínio")
		}
		return host(value)
	case "MX":
		if prio < 0 || prio > 65535 {
			return errors.New("prioridade inválida")
		}
		return host(value)
	case "TXT":
		if value == "" || len(value) > 2000 {
			return errors.New("texto vazio ou demasiado longo")
		}
		for _, r := range value {
			if r < 32 || r > 126 {
				return errors.New("TXT aceita apenas ASCII")
			}
		}
	case "CAA":
		if !caaRe.MatchString(value) {
			return errors.New(`CAA inválido (ex.: 0 issue "letsencrypt.org")`)
		}
	default:
		return fmt.Errorf("tipo %q não suportado", typ)
	}
	return nil
}

// Overlaps reports whether two domains are equal or one contains the other.
// It is used to stop one customer from claiming a subdomain of another's domain.
func Overlaps(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}
