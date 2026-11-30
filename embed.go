package main

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed all:public
var embeddedUI embed.FS

func uiHandler() http.Handler {
	sub, err := fs.Sub(embeddedUI, "public")
	if err != nil {
		panic(err)
	}
	return http.FileServer(http.FS(sub))
}

func indexHTML() []byte {
	b, err := fs.ReadFile(embeddedUI, "public/index.html")
	if err != nil {
		panic(err)
	}
	return b
}
