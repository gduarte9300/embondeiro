package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

type Server struct {
	Conf Config
	mu   sync.Mutex // one change to the system at a time
}

func fail(w http.ResponseWriter, err error) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write(toJSON(map[string]string{"error": err.Error()}))
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /do/{action}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("action")
		h, ok := actions[name]
		if !ok {
			fail(w, errors.New("ação desconhecida"))
			return
		}
		req := &Req{}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(req); err != nil {
			fail(w, errors.New("pedido inválido"))
			return
		}
		read := slices.Contains([]string{"server.info", "account.get", "account.usage", "log.stats"}, name)
		if !read {
			s.mu.Lock()
			defer s.mu.Unlock()
		}
		out, err := h(s, req)
		if !read {
			log.Printf("ação=%s conta=%s erro=%v", name, req.User, err)
		}
		if err != nil {
			fail(w, err)
			return
		}
		_, _ = w.Write(toJSON(out))
	})
	// file operations: ?user=&op=&path=&to=, body and response are raw bytes
	m.HandleFunc("POST /file", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		a, err := load(q.Get("user"))
		if err != nil {
			fail(w, err)
			return
		}
		op := q.Get("op")
		if !slices.Contains([]string{"list", "get", "put", "mkdir", "rm", "mv", "chmod", "extract"}, op) {
			fail(w, errors.New("operação desconhecida"))
			return
		}
		out := &lazyWriter{w: w}
		if err := asUser(r.Context(), a, r.Body, out, op, q.Get("path"), q.Get("to")); err != nil {
			if out.wrote { // too late for a status code: cut the connection
				panic(http.ErrAbortHandler)
			}
			fail(w, err)
		}
	})
	m.HandleFunc("POST /backup", func(w http.ResponseWriter, r *http.Request) {
		a, err := load(r.URL.Query().Get("user"))
		if err == nil {
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
			defer cancel()
			var name string
			if name, err = s.backup(ctx, a); err == nil {
				_, _ = w.Write(toJSON(name))
				return
			}
		}
		fail(w, err)
	})
	return m
}

type lazyWriter struct {
	w     io.Writer
	wrote bool
}

func (l *lazyWriter) Write(b []byte) (int, error) { l.wrote = true; return l.w.Write(b) }

// Serve listens on the unix socket. Only root and the panel's group may open it.
func Serve(gid int) error {
	conf, err := LoadConfig()
	if err != nil {
		return err
	}
	dir := Socket[:strings.LastIndex(Socket, "/")]
	if err := errors.Join(os.MkdirAll(dir, 0o750), os.Chown(dir, 0, gid), os.Chmod(dir, 0o750)); err != nil {
		return err
	}
	_ = os.Remove(Socket)
	l, err := net.Listen("unix", Socket)
	if err != nil {
		return err
	}
	if err := errors.Join(os.Chown(Socket, 0, gid), os.Chmod(Socket, 0o660)); err != nil {
		return err
	}
	log.Printf("agente à escuta em %s", Socket)
	return http.Serve(l, (&Server{Conf: conf}).Handler())
}

// Client is used by the web process.
type Client struct{ h *http.Client }

func NewClient() *Client {
	return &Client{&http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", Socket)
	}}}}
}

func (c *Client) post(ctx context.Context, url string, body io.Reader) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", "http://agent"+url, body)
	if err != nil {
		return nil, err
	}
	res, err := c.h.Do(req)
	if err != nil {
		log.Print(err)
		return nil, errors.New("o agente do servidor não responde")
	}
	if res.StatusCode != 200 {
		defer res.Body.Close()
		var e struct{ Error string }
		if json.NewDecoder(res.Body).Decode(&e) != nil || e.Error == "" {
			e.Error = "erro no agente"
		}
		return nil, errors.New(e.Error)
	}
	return res.Body, nil
}

func (c *Client) Do(ctx context.Context, action string, r Req, out any) error {
	b, err := c.post(ctx, "/do/"+action, strings.NewReader(string(toJSON(r))))
	if err != nil {
		return err
	}
	defer b.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(b).Decode(out)
}

func (c *Client) File(ctx context.Context, user, op, path, to string, body io.Reader) (io.ReadCloser, error) {
	return c.post(ctx, "/file?"+query("user", user, "op", op, "path", path, "to", to), body)
}

func (c *Client) Backup(ctx context.Context, user string) error {
	b, err := c.post(ctx, "/backup?"+query("user", user), nil)
	if err != nil {
		return err
	}
	return b.Close()
}
