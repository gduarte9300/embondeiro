package store

import (
	"path/filepath"
	"testing"
)

func TestIDsAreNeverReused(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, _ := s.AddUser(User{Name: "a", Role: Reseller}, "x")
	if err := s.AddPackage(Package{OwnerID: a, Name: "p"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(a); err != nil {
		t.Fatal(err)
	}
	b, _ := s.AddUser(User{Name: "b", Role: Reseller}, "x")
	if l, _ := s.Packages(a); a == b || len(l) != 0 {
		t.Fatal("o novo revendedor herdou dados do antigo")
	}
}
