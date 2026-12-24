package valid

import "testing"

func TestRejects(t *testing.T) {
	bad := map[string]error{
		"user root":       User("root"),
		"user injection":  User("ab;id"),
		"user underscore": User("ab_c"),
		"user newline":    User("ab\n"),
		"domain newline":  Domain("a.com\n"),
		"domain brace":    Domain("a.com;}"),
		"domain ip":       Domain("1.2.3.4"),
		"docroot up":      DocRoot("public_html/../../etc"),
		"docroot abs":     DocRoot("/etc"),
		"docroot hidden":  DocRoot("public_html/.ssh"),
		"docroot space":   DocRoot("a b"),
		"cron newline":    Cron("* * * * *", "true\n* * * * * id"),
		"cron schedule":   Cron("* * * * * root", "id"),
		"pass newline":    Password("abcdefghijk\nroot:x"),
		"dns newline":     Record("a", "TXT", "x\n$INCLUDE /etc/passwd", 300, 0),
		"dns name":        Record("$INCLUDE", "A", "1.2.3.4", 300, 0),
		"dns a":           Record("a", "A", "::1", 300, 0),
		"dns cname root":  Record("@", "CNAME", "b.com", 300, 0),
		"dns type":        Record("a", "SOA", "x", 300, 0),
		"mail newline":    Email("a@b.com\nx@y.com"),
		"suffix quote":    Suffix("a`b"),
	}
	for n, err := range bad {
		if err == nil {
			t.Errorf("%s: aceite, devia ser recusado", n)
		}
	}
}

func TestAccepts(t *testing.T) {
	good := map[string]error{
		"user":   User("maria1"),
		"domain": Domain("loja.exemplo.co.mz"),
		"doc":    DocRoot("public_html/loja"),
		"cron":   Cron("*/5 1-3 * * 0", "php ~/a.php > /dev/null 2>&1"),
		"txt":    Record("_dmarc", "TXT", `v=DMARC1; p=none; "x"`, 300, 0),
		"mx":     Record("@", "MX", "mail.exemplo.com.", 300, 10),
		"wild":   Record("*", "A", "1.2.3.4", 300, 0),
		"caa":    Record("@", "CAA", `0 issue "letsencrypt.org"`, 300, 0),
		"v6":     Record("@", "AAAA", "2001:db8::1", 300, 0),
	}
	for n, err := range good {
		if err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestOverlaps(t *testing.T) {
	if !Overlaps("loja.a.com", "a.com") || !Overlaps("a.com", "a.com") || Overlaps("ba.com", "a.com") {
		t.Fatal("regra de sobreposição errada")
	}
}
