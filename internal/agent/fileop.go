package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type FileInfo struct {
	Name  string    `json:"name"`
	Dir   bool      `json:"dir"`
	Link  bool      `json:"link"`
	Size  int64     `json:"size"`
	Mode  string    `json:"mode"`
	Mtime time.Time `json:"mtime"`
}

// CleanPath turns user input into a path relative to the home directory.
func CleanPath(p string) string {
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		return "."
	}
	return p
}

// FileOp runs already demoted to the customer's uid. os.Root adds a second
// barrier: paths and symlinks cannot leave the home directory.
func FileOp(args []string) error {
	if os.Getuid() == 0 {
		return errors.New("fileop não corre como root")
	}
	if len(args) < 3 {
		return errors.New("argumentos em falta")
	}
	home, op, p := args[0], args[1], CleanPath(args[2])
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer root.Close()
	noRoot := func() error {
		if p == "." {
			return errors.New("operação não permitida na pasta principal")
		}
		return nil
	}
	switch op {
	case "list":
		d, err := root.Open(p)
		if err != nil {
			return err
		}
		defer d.Close()
		es, err := d.ReadDir(5000)
		if err != nil && err != io.EOF {
			return err
		}
		out := []FileInfo{}
		for _, e := range es {
			i, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, FileInfo{e.Name(), e.IsDir(), i.Mode()&fs.ModeSymlink != 0, i.Size(), i.Mode().String(), i.ModTime()})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Dir != out[j].Dir {
				return out[i].Dir
			}
			return out[i].Name < out[j].Name
		})
		return json.NewEncoder(os.Stdout).Encode(out)
	case "get":
		f, err := root.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if i, err := f.Stat(); err != nil || !i.Mode().IsRegular() {
			return errors.New("não é um ficheiro")
		}
		_, err = io.Copy(os.Stdout, f)
		return err
	case "put":
		if err := noRoot(); err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if i, err := root.Stat(p); err == nil {
			if !i.Mode().IsRegular() {
				return errors.New("não é um ficheiro")
			}
			mode = i.Mode().Perm()
		}
		tmp := p + ".emb-tmp"
		f, err := root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, os.Stdin)
		if e := f.Close(); err == nil {
			err = e
		}
		if err == nil {
			err = root.Rename(tmp, p)
		}
		if err != nil {
			_ = root.Remove(tmp)
		}
		return err
	case "mkdir":
		return root.MkdirAll(p, 0o755)
	case "rm":
		if err := noRoot(); err != nil {
			return err
		}
		return root.RemoveAll(p)
	case "mv":
		if err := noRoot(); err != nil {
			return err
		}
		if len(args) < 4 || CleanPath(args[3]) == "." {
			return errors.New("destino em falta")
		}
		to := CleanPath(args[3])
		if _, err := root.Lstat(to); err == nil {
			return errors.New("já existe um item com esse nome")
		}
		return root.Rename(p, to)
	case "chmod":
		if err := noRoot(); err != nil {
			return err
		}
		var m uint32
		if len(args) < 4 || len(args[3]) != 3 {
			return errors.New("permissões inválidas")
		}
		if _, err := fmt.Sscanf(args[3], "%o", &m); err != nil {
			return errors.New("permissões inválidas")
		}
		return root.Chmod(p, fs.FileMode(m))
	case "extract":
		dir := filepath.Join(home, path.Dir(p))
		full := filepath.Join(home, p)
		var c *exec.Cmd
		switch {
		case strings.HasSuffix(p, ".zip"):
			c = exec.Command("unzip", "-qo", full, "-d", dir)
		case strings.HasSuffix(p, ".tar.gz"), strings.HasSuffix(p, ".tgz"):
			c = exec.Command("tar", "-xzf", full, "-C", dir)
		default:
			return errors.New("formato não suportado (use .zip ou .tar.gz)")
		}
		if o, err := c.CombinedOutput(); err != nil {
			return fmt.Errorf("falha ao extrair: %s", o)
		}
		return nil
	case "backup": // p is the archive path
		if err := root.MkdirAll(backupDir, 0o700); err != nil {
			return err
		}
		o, err := exec.Command("tar", "-czf", filepath.Join(home, p), "--exclude=./"+backupDir+"/*.tar.gz", "--exclude=./tmp", "-C", home, ".").CombinedOutput()
		// exit 1 means "a file changed while being read": normal on a live site
		if x, ok := errors.AsType[*exec.ExitError](err); ok && x.ExitCode() == 1 {
			err = nil
		}
		if err != nil {
			_ = root.Remove(p) // never leave a broken archive that looks usable
			return fmt.Errorf("tar: %s", o)
		}
		return nil
	}
	return errors.New("operação desconhecida")
}
