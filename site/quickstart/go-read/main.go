package main

import (
	"context"
	"fmt"
	"log"

	"github.com/boreale-labs/lantern-sdk/go/static"
)

func main() {
	ctx := context.Background()
	library, err := static.Open("https://lantern.boreale.dev/demo/", static.Options{})
	if err != nil {
		log.Fatal(err)
	}
	hello, err := library.Handshake(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(hello.Name)
	for app, err := range library.Apps(ctx, "switch") {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(app.Type, *app.Name)
	}
}
