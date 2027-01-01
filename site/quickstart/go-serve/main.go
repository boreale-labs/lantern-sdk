package main

import (
	"log"
	"net/http"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func main() {
	library := server.NewMemoryLibrary("/api/lantern")
	name := "Frost Garden"
	if _, err := library.AddAppBytes(lantern.App{
		Name:     &name,
		Platform: "switch",
		TitleID:  "0100ABCD00010000",
		AppID:    "0100ABCD00010000",
		Type:     "base",
		Format:   "nsp",
	}, []byte("a made-up game")); err != nil {
		log.Fatal(err)
	}

	srv, err := server.New(library, server.Options{
		UID:  "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f",
		Name: "My shelf",
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", srv))
}
