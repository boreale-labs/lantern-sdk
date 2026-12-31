// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// L-9.6-1: parents and sealed, on one request and on a resumable upload, nil and empty parents apart, and both given
// back by the listing of this package's server.
func TestSaveLineageIsSentAndListed(t *testing.T) {
	ctx := t.Context()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	accounts, creds, err := demo.Accounts()
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(lib, server.Options{UID: demo.UID, Name: "Test shelf", Accounts: accounts, Saves: server.NewMemorySaves(), EncryptedSaves: true})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var headers []string // Lantern-Save-Parents of the last save of one request
	var document map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/saves/") {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			mu.Lock()
			if strings.HasSuffix(r.URL.Path, "/uploads") {
				document = nil
				_ = json.Unmarshal(body, &document)
			} else {
				headers = r.Header.Values("Lantern-Save-Parents")
			}
			mu.Unlock()
		}
		s.ServeHTTP(w, r)
	}))
	defer ts.Close()
	defer s.Shutdown()
	c, err := client.New(ts.URL+demo.Base, client.Options{Token: creds.Token, Key: creds.Key, Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	const title = "0100AB1200010000"
	zip := []byte("PK\x05\x06" + strings.Repeat("\x00", 18))
	for _, x := range []struct {
		parents []string
		header  []string
		field   any
	}{{nil, nil, nil}, {[]string{}, []string{"none"}, []any{}}, {[]string{"s_1", "s_2"}, []string{"s_1,s_2"}, []any{"s_1", "s_2"}}} {
		meta := client.SaveMeta{Parents: x.parents}
		one, err := c.UploadSave(ctx, title, meta, zip)
		if err != nil {
			t.Fatal(err)
		}
		chunked, err := c.UploadSaveResumable(ctx, title, meta, bytes.NewReader(zip), int64(len(zip)), nil)
		if err != nil {
			t.Fatal(err)
		}
		field, present := document["parents"]
		if !reflect.DeepEqual(headers, x.header) || present != (x.field != nil) || !reflect.DeepEqual(field, x.field) {
			t.Errorf("%#v: header %q, document %v", x.parents, headers, document)
		}
		for _, save := range []*lantern.Save{one, chunked} {
			if !reflect.DeepEqual(save.Parents, x.parents) || save.Sealed != nil {
				t.Errorf("%#v given back as %#v", x.parents, save.Parents)
			}
		}
	}

	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	block := &lantern.SaveBlock{Person: lantern.NewPersonID(), Name: "Lea", Copy: strings.Repeat("a", 32),
		CopyParents: []string{strings.Repeat("b", 32)}}
	meta := client.SaveMeta{Parents: []string{"s_1"}, Block: block}
	one, err := c.UploadEncryptedSave(ctx, title, meta, key, zip)
	if err != nil {
		t.Fatal(err)
	}
	chunked, err := c.UploadEncryptedSaveResumable(ctx, title, meta, key, bytes.NewReader(zip), int64(len(zip)), nil)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := c.Saves(ctx, "", title)
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, save := range listed.Saves {
		if got, ok := lantern.ReadSaveBlock(key, &save); ok && (save.SaveID == one.SaveID || save.SaveID == chunked.SaveID) &&
			got.Name == "Lea" && got.Person == block.Person &&
			got.Copy == block.Copy && slices.Equal(got.CopyParents, block.CopyParents) {
			read++
		}
	}
	if read != 2 || block.SHA256 != "" || meta.Sealed != "" {
		t.Errorf("%d blocks read", read)
	}
	hello, err := c.Handshake(ctx)
	if err != nil || hello.Limits.SaveLineage == nil || !*hello.Limits.SaveLineage || *hello.Limits.SavesTotalSize != 2<<30 {
		t.Errorf("limits: %+v %v", hello, err)
	}

	headers, document = nil, nil
	for name, bad := range map[string]client.SaveMeta{
		"9 parents":        {Parents: strings.Split("a,b,c,d,e,f,g,h,i", ",")},
		"twice":            {Parents: []string{"a", "a"}},
		"not an id":        {Parents: []string{"a b"}},
		"an id of none":    {Parents: []string{"none"}},
		"sealed in clear":  {Sealed: "AAAA"},
		"a block in clear": {Block: block},
	} {
		if _, err := c.UploadSave(ctx, title, bad, zip); err == nil || headers != nil {
			t.Error("sent:", name)
		}
	}
}
