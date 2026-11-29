package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"sync"
)

// staticVersions maps each embedded static file to a short hash of its content. Pages link to
// /static/<name>?v=<hash>, so a browser fetches a file again exactly when it changes, and an
// upgrade never pairs new pages with cached CSS or scripts.
var staticVersions = sync.OnceValue(func() map[string]string {
	versions := map[string]string{}
	err := fs.WalkDir(staticFiles, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := staticFiles.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		versions[path[len("static/"):]] = hex.EncodeToString(sum[:6])
		return nil
	})
	if err != nil {
		panic(err)
	}
	return versions
})

// staticURL returns the versioned URL of an embedded static file.
func staticURL(name string) string {
	v, ok := staticVersions()[name]
	if !ok {
		panic("no static file " + name)
	}
	return "/static/" + name + "?v=" + v
}
