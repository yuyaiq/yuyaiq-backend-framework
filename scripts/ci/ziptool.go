package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/zip"
	"io"
	"os"
	"path/filepath"
)

func chk(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	p, v, src, dest, t := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5]
	mv := module.Version{Path: p, Version: v}
	dir := filepath.Join(dest, p, "@v")
	chk(os.MkdirAll(dir, 0700))
	base := filepath.Join(dir, v)
	f, e := os.Create(base + ".zip")
	chk(e)
	chk(zip.CreateFromDir(f, mv, src))
	chk(f.Close())
	_, e = zip.CheckZip(mv, base+".zip")
	chk(e)
	b, e := os.ReadFile(filepath.Join(src, "go.mod"))
	chk(e)
	chk(os.WriteFile(base+".mod", b, 0600))
	info, e := json.Marshal(struct{ Version, Time string }{v, t})
	chk(e)
	chk(os.WriteFile(base+".info", info, 0600))
	chk(os.WriteFile(filepath.Join(dir, "list"), []byte(v+"\n"), 0600))
	s, e := dirhash.HashZip(base+".zip", dirhash.Hash1)
	chk(e)
	ms, e := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return os.Open(base + ".mod") })
	chk(e)
	out := map[string]string{"path": p, "version": v, "info_time": t, "go_sum": s, "go_mod_sum": ms}
	for _, ext := range []string{"zip", "mod", "info"} {
		b, e := os.ReadFile(base + "." + ext)
		chk(e)
		out[ext+"_sha256"] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	chk(json.NewEncoder(os.Stdout).Encode(out))
}
