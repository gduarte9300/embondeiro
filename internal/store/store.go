// Package store keeps logins, packages, sessions and the audit trail.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const (
	Admin    = "admin"
	Reseller = "reseller"
	Client   = "account"
)

type User struct {
	ID          int64
	Name        string
	Role        string
	Email       string
	OwnerID     int64
	OwnerName   string
	PackageID   int64
	PackageName string
	Domain      string
	Suspended   bool
	MaxAccounts int
	TOTP        string
	Created     time.Time
}

type Package struct {
	ID        int64
	OwnerID   int64
	Name      string
	DiskMB    int
	Domains   int
	Databases int
	Mailboxes int
	InUse     int
}

type Session struct {
	Token  string // only set by NewSession
	UserID int64
	ActAs  int64 // account opened by an admin or reseller
	CSRF   string
}

type Event struct {
	At                      time.Time
	Actor, IP, What, Target string
	OK                      bool
}

type Store struct{ db *sql.DB }

// AUTOINCREMENT matters: a reused id would hand one user's things to the next.
const schema = `
CREATE TABLE IF NOT EXISTS packages(id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, name TEXT NOT NULL, disk_mb INT NOT NULL, domains INT NOT NULL, databases INT NOT NULL, mailboxes INT NOT NULL, UNIQUE(owner_id,name));
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL CHECK(role IN('admin','reseller','account')), email TEXT NOT NULL DEFAULT '', pass TEXT NOT NULL,
 owner_id INTEGER NOT NULL DEFAULT 0, package_id INTEGER NOT NULL DEFAULT 0, domain TEXT NOT NULL DEFAULT '', suspended INT NOT NULL DEFAULT 0, max_accounts INT NOT NULL DEFAULT 0, totp TEXT NOT NULL DEFAULT '', created INT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, act_as INTEGER NOT NULL DEFAULT 0, csrf TEXT NOT NULL, expires INT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INT NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL, what TEXT NOT NULL, target TEXT NOT NULL, ok INT NOT NULL);
`

func Open(file string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+file+"?_pragma=foreign_keys(1)&_pragma=journal_mode(wal)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(schema)
	return &Store{db}, err
}

func (s *Store) Close() error { return s.db.Close() }

func Random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hash(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

const userCols = `u.id,u.name,u.role,u.email,u.owner_id,COALESCE(o.name,''),u.package_id,COALESCE(p.name,''),u.domain,u.suspended,u.max_accounts,u.totp,u.created
 FROM users u LEFT JOIN users o ON o.id=u.owner_id LEFT JOIN packages p ON p.id=u.package_id `

func (s *Store) users(where string, args ...any) ([]User, error) {
	rows, err := s.db.Query("SELECT "+userCols+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var c int64
		if err := rows.Scan(&u.ID, &u.Name, &u.Role, &u.Email, &u.OwnerID, &u.OwnerName, &u.PackageID, &u.PackageName, &u.Domain, &u.Suspended, &u.MaxAccounts, &u.TOTP, &c); err != nil {
			return nil, err
		}
		u.Created = time.Unix(c, 0)
		out = append(out, u)
	}
	return out, rows.Err()
}

var ErrNotFound = errors.New("não encontrado")

func (s *Store) User(id int64) (User, error) {
	l, err := s.users("WHERE u.id=?", id)
	if err == nil && len(l) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	return l[0], nil
}

// Accounts lists the accounts visible to u: all for an admin, own for a reseller.
func (s *Store) Accounts(u User) ([]User, error) {
	if u.Role == Admin {
		return s.users("WHERE u.role='account' ORDER BY u.name")
	}
	return s.users("WHERE u.role='account' AND u.owner_id=? ORDER BY u.name", u.ID)
}

func (s *Store) Resellers() ([]User, error) {
	return s.users("WHERE u.role='reseller' ORDER BY u.name")
}

func (s *Store) AddUser(u User, pass string) (int64, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pass), 11)
	if err != nil {
		return 0, err
	}
	r, err := s.db.Exec("INSERT INTO users(name,role,email,pass,owner_id,package_id,domain,max_accounts,created) VALUES(?,?,?,?,?,?,?,?,?)",
		u.Name, u.Role, u.Email, string(h), u.OwnerID, u.PackageID, u.Domain, u.MaxAccounts, time.Now().Unix())
	if err != nil {
		return 0, errors.New("esse nome de utilizador já existe no painel")
	}
	return r.LastInsertId()
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.db.Exec("DELETE FROM packages WHERE owner_id=?; DELETE FROM users WHERE id=?", id, id)
	return err
}

func (s *Store) SetPassword(id int64, pass string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(pass), 11)
	if err == nil {
		_, err = s.db.Exec("UPDATE users SET pass=? WHERE id=?", string(h), id)
	}
	return err
}

func (s *Store) SetSuspended(id int64, on bool) error {
	_, err := s.db.Exec("UPDATE users SET suspended=? WHERE id=?", on, id)
	return err
}

func (s *Store) SetPackage(id, pkg int64) error {
	_, err := s.db.Exec("UPDATE users SET package_id=? WHERE id=?", pkg, id)
	return err
}

func (s *Store) SetTOTP(id int64, secret string) error {
	_, err := s.db.Exec("UPDATE users SET totp=? WHERE id=?", secret, id)
	return err
}

var dummy, _ = bcrypt.GenerateFromPassword([]byte("x"), 11)

// Login always spends the same time, whether or not the user exists.
func (s *Store) Login(name, pass string) (User, error) {
	var id int64
	h := string(dummy)
	_ = s.db.QueryRow("SELECT id,pass FROM users WHERE name=?", name).Scan(&id, &h)
	if bcrypt.CompareHashAndPassword([]byte(h), []byte(pass)) != nil || id == 0 {
		return User{}, errors.New("utilizador ou palavra-passe errados")
	}
	return s.User(id)
}

func (s *Store) NewSession(user int64) (Session, error) {
	x := Session{Token: Random(32), UserID: user, CSRF: Random(16)}
	now := time.Now()
	_, _ = s.db.Exec("DELETE FROM sessions WHERE expires<?", now.Unix())
	_, err := s.db.Exec("INSERT INTO sessions VALUES(?,?,0,?,?)", hash(x.Token), user, x.CSRF, now.Add(12*time.Hour).Unix())
	return x, err
}

func (s *Store) Session(token string) (Session, error) {
	x := Session{Token: token}
	err := s.db.QueryRow("SELECT user_id,act_as,csrf FROM sessions WHERE token=? AND expires>?", hash(token), time.Now().Unix()).Scan(&x.UserID, &x.ActAs, &x.CSRF)
	return x, err
}

func (s *Store) ActAs(token string, account int64) error {
	_, err := s.db.Exec("UPDATE sessions SET act_as=? WHERE token=?", account, hash(token))
	return err
}

func (s *Store) EndSession(token string) {
	_, _ = s.db.Exec("DELETE FROM sessions WHERE token=?", hash(token))
}

// EndOthers closes every other session of a user (after a password change).
func (s *Store) EndOthers(user int64, keep string) {
	_, _ = s.db.Exec("DELETE FROM sessions WHERE user_id=? AND token<>?", user, hash(keep))
}

func (s *Store) Packages(owner int64) ([]Package, error) {
	rows, err := s.db.Query("SELECT id,owner_id,name,disk_mb,domains,databases,mailboxes,(SELECT count(*) FROM users WHERE package_id=packages.id) FROM packages WHERE owner_id=? ORDER BY name", owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		var p Package
		if err := rows.Scan(&p.ID, &p.OwnerID, &p.Name, &p.DiskMB, &p.Domains, &p.Databases, &p.Mailboxes, &p.InUse); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) Package(id int64) (p Package, err error) {
	err = s.db.QueryRow("SELECT id,owner_id,name,disk_mb,domains,databases,mailboxes FROM packages WHERE id=?", id).
		Scan(&p.ID, &p.OwnerID, &p.Name, &p.DiskMB, &p.Domains, &p.Databases, &p.Mailboxes)
	if err != nil {
		err = errors.New("pacote não encontrado")
	}
	return
}

func (s *Store) AddPackage(p Package) error {
	_, err := s.db.Exec("INSERT INTO packages(owner_id,name,disk_mb,domains,databases,mailboxes) VALUES(?,?,?,?,?,?)", p.OwnerID, p.Name, p.DiskMB, p.Domains, p.Databases, p.Mailboxes)
	if err != nil {
		return errors.New("já existe um pacote com esse nome")
	}
	return nil
}

func (s *Store) DeletePackage(id int64) error {
	r, err := s.db.Exec("DELETE FROM packages WHERE id=? AND NOT EXISTS(SELECT 1 FROM users WHERE package_id=?)", id, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return errors.New("o pacote está em uso")
	}
	return nil
}

func (s *Store) Log(actor, ip, what, target string, ok bool) {
	_, _ = s.db.Exec("INSERT INTO audit(at,actor,ip,what,target,ok) VALUES(?,?,?,?,?,?)", time.Now().Unix(), actor, ip, what, target, ok)
}

func (s *Store) Audit(n int) ([]Event, error) {
	rows, err := s.db.Query("SELECT at,actor,ip,what,target,ok FROM audit ORDER BY id DESC LIMIT ?", n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&at, &e.Actor, &e.IP, &e.What, &e.Target, &e.OK); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) AdminID() (id int64, err error) {
	err = s.db.QueryRow("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1").Scan(&id)
	return
}
