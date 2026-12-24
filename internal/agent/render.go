package agent

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"
	"time"
)

// Everything in this file is pure: state in, configuration text out.

var vhostTmpl = template.Must(template.New("vhost").Parse(`# Gerado pelo Embondeiro. Não edite: será substituído.
{{range $d := .A.Domains}}{{range $tls := $.Modes $d}}server {
    {{if $tls}}listen 443 ssl;{{if $.V6}} listen [::]:443 ssl;{{end}}
    ssl_certificate {{$.Cert $d "crt"}};
    ssl_certificate_key {{$.Cert $d "key"}};{{else}}listen 80;{{if $.V6}} listen [::]:80;{{end}}{{end}}
    server_name {{$d.Name}} www.{{$d.Name}};
    root {{$.A.Home}}/{{$d.DocRoot}};
    index index.php index.html index.htm;
    access_log /var/log/embondeiro/{{$d.Name}}.access.log;
    error_log /var/log/embondeiro/{{$d.Name}}.error.log;
    client_max_body_size 128m;
    # impede que uma conta publique ficheiros de outra através de symlinks
    disable_symlinks if_not_owner from=$document_root;
    location ^~ /.well-known/acme-challenge/ { root /var/lib/embondeiro/acme; }
{{if $.A.Suspended}}    location / { default_type text/html; return 503 "<!doctype html><meta charset=utf-8><title>Conta suspensa</title><h1>Conta suspensa</h1><p>Contacte o seu fornecedor de alojamento.</p>"; }
{{else}}    location ~ /\. { deny all; }
    location / { try_files $uri $uri/ /index.php?$args; }
    location ~ \.php$ {
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTP_PROXY "";
        fastcgi_pass unix:/run/php/emb-{{$.A.User}}.sock;
    }
{{end}}}
{{end}}{{end}}`))

type vhostData struct {
	A  *Account
	V6 bool
}

func (vhostData) Modes(d Domain) []bool {
	if d.SSL == "" {
		return []bool{false}
	}
	return []bool{false, true}
}

func (vhostData) Cert(d Domain, kind string) string {
	if d.SSL == "le" {
		return "/etc/letsencrypt/live/" + d.Name + map[string]string{"crt": "/fullchain.pem", "key": "/privkey.pem"}[kind]
	}
	return CertDir + "/" + d.Name + "." + kind
}

func renderVhosts(a *Account, v6 bool) (string, error) {
	var b bytes.Buffer
	err := vhostTmpl.Execute(&b, vhostData{a, v6})
	return b.String(), err
}

func renderPool(a *Account) string {
	h := a.Home()
	return fmt.Sprintf(`; Gerado pelo Embondeiro. Não edite: será substituído.
[emb-%[1]s]
user = %[1]s
group = %[1]s
listen = /run/php/emb-%[1]s.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 20s
pm.max_requests = 500
chdir = %[2]s
php_admin_value[open_basedir] = %[2]s:/usr/share/php
php_admin_value[upload_tmp_dir] = %[2]s/tmp
php_admin_value[sys_temp_dir] = %[2]s/tmp
php_admin_value[session.save_path] = %[2]s/tmp
php_admin_value[error_log] = %[2]s/logs/php.log
php_admin_flag[log_errors] = on
php_value[upload_max_filesize] = 128M
php_value[post_max_size] = 128M
`, a.User, h)
}

func defaultZone(ip, host string) []Record {
	return []Record{
		{"@", "NS", "ns1." + host + ".", 3600, 0},
		{"@", "NS", "ns2." + host + ".", 3600, 0},
		{"@", "A", ip, 3600, 0},
		{"www", "CNAME", "", 3600, 0}, // filled in by newZone
		{"mail", "A", ip, 3600, 0},
		{"@", "MX", "", 3600, 10},
		{"@", "TXT", "v=spf1 mx a -all", 3600, 0},
	}
}

func newZone(domain, ip, host string) []Record {
	z := defaultZone(ip, host)
	z[3].Value = domain + "."
	z[5].Value = "mail." + domain + "."
	return z
}

func renderZone(recs []Record, host string, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "$TTL 3600\n@ IN SOA ns1.%s. hostmaster.%s. (%d 7200 1800 1209600 3600)\n", host, host, now.Unix())
	for _, r := range recs {
		v := r.Value
		switch r.Type {
		case "MX":
			v = fmt.Sprintf("%d %s", r.Prio, fqdn(v))
		case "CNAME", "NS":
			v = fqdn(v)
		case "TXT":
			v = quoteTXT(v)
		}
		fmt.Fprintf(&b, "%s %d IN %s %s\n", r.Name, r.TTL, r.Type, v)
	}
	return b.String()
}

func fqdn(s string) string { return strings.TrimSuffix(s, ".") + "." }

// quoteTXT splits long texts into the 255 byte strings DNS allows.
func quoteTXT(s string) string {
	var parts []string
	for len(s) > 0 {
		n := min(len(s), 255)
		p := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s[:n])
		parts = append(parts, `"`+p+`"`)
		s = s[n:]
	}
	return "( " + strings.Join(parts, " ") + " )"
}

func renderCrontab(a *Account) string {
	b := &strings.Builder{}
	b.WriteString("# Gerado pelo Embondeiro\nMAILTO=\"\"\n")
	for _, c := range a.Crons {
		fmt.Fprintf(b, "%s %s\n", c.Schedule, c.Command)
	}
	return b.String()
}

type mailMaps struct{ domains, mailboxes, aliases, passwd string }

func renderMail(all []*Account, ids func(*Account) (uint32, uint32, error)) (mailMaps, error) {
	var d, m, al, p strings.Builder
	for _, a := range all {
		if a.Suspended {
			continue
		}
		uid, gid, err := ids(a)
		if err != nil {
			return mailMaps{}, err
		}
		for _, x := range a.Domains {
			fmt.Fprintf(&d, "%s ok\n", x.Name)
		}
		for _, x := range a.Mailboxes {
			local, dom, _ := strings.Cut(x.Addr, "@")
			fmt.Fprintf(&m, "%s %s\n", x.Addr, x.Addr)
			fmt.Fprintf(&p, "%s:%s:%d:%d::%s/mail/%s/%s::\n", x.Addr, x.Hash, uid, gid, a.Home(), dom, local)
		}
		to := map[string][]string{}
		var order []string
		for _, f := range a.Forwards {
			if to[f.From] == nil {
				order = append(order, f.From)
			}
			to[f.From] = append(to[f.From], f.To)
		}
		for _, from := range order {
			fmt.Fprintf(&al, "%s %s\n", from, strings.Join(to[from], ", "))
		}
	}
	return mailMaps{d.String(), m.String(), al.String(), p.String()}, nil
}
