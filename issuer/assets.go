package main

import (
	"embed"
	"io/fs"
)

//go:embed public/*
var embeddedPublic embed.FS

func publicFS() fs.FS {
	sub, err := fs.Sub(embeddedPublic, "public")
	if err != nil {
		panic(err)
	}
	return sub
}
