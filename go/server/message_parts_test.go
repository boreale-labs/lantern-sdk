// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// What a message holds beyond its text (SPEC.md § 5.9): its level, its blocks, its image, its buttons, its answers and
// what was seen of it.

const (
	later = "2026-12-06T12:00:00Z" // after the desk's clock
	plain = "Hello\n\n- One two\n- x"
)

// object is a JSON object, written as such.
func object(t *testing.T, text string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func yesNo() lantern.MessageAction {
	return lantern.Button{Kind: "answer", Choices: []lantern.Choice{{ID: "yes", Label: "It works"}, {ID: "no", Label: "Still broken"}}}.MessageAction()
}

func opens(kind, title string) lantern.MessageAction {
	return lantern.Button{Kind: kind, Platform: "switch", TitleID: title}.MessageAction()
}

func blocks() []lantern.MessageBlock {
	return []lantern.MessageBlock{
		lantern.TextBlock{Kind: "heading", Runs: []lantern.Run{{Text: "Hello"}}}.MessageBlock(),
		lantern.TextBlock{Kind: "list", Items: [][]lantern.Run{{{Text: "One "}, {Text: "two", Bold: true}}, {{Text: "x"}}}}.MessageBlock(),
	}
}

// pictures are the images of the specification's vectors, by their name.
func pictures(t *testing.T) map[string][]byte {
	t.Helper()
	var v struct {
		Images []struct {
			Name string `json:"name"`
			Data []byte `json:"data"`
		} `json:"images"`
	}
	testutil.Vectors(t, "messages", &v)
	out := map[string][]byte{}
	for _, i := range v.Images {
		out[i.Name] = i.Data
	}
	return out
}

func richDesk(t *testing.T) *desk {
	return newDesk(t, server.Options{MessageParts: server.AllMessageParts()})
}

func (d *desk) hello(token string) lantern.Handshake {
	d.t.Helper()
	r := d.do("GET", "/.well-known/lantern", nil, "Authorization", "Bearer "+token)
	r.valid(d.t, "handshake")
	var hello lantern.Handshake
	r.json(d.t, &hello)
	return hello
}

func (d *desk) put(token string, data []byte, name string) response {
	d.t.Helper()
	return d.as(token, "PUT", "/admin/messages/images/"+name, data, "Content-Type", "image/png")
}

func (d *desk) recipients(id string) map[string]lantern.MessageRecipient {
	d.t.Helper()
	r := d.as("et_ada", "GET", "/admin/messages/"+id+"/recipients", nil)
	r.valid(d.t, "admin-message-recipients")
	var page lantern.AdminMessageRecipients
	r.json(d.t, &page)
	out := map[string]lantern.MessageRecipient{}
	for _, to := range page.Items {
		out[to.User] = to
	}
	return out
}

func (d *desk) account(token string) lantern.AccountDetails {
	d.t.Helper()
	r := d.as(token, "GET", "/account", nil)
	r.valid(d.t, "account")
	var doc lantern.AccountDetails
	r.json(d.t, &doc)
	return doc
}

func kindsOf(actions []lantern.MessageAction) string {
	out := []string{}
	for _, a := range actions {
		out = append(out, a.Kind)
	}
	return strings.Join(out, " ")
}

// L-5.9-34, L-5.9-36, L-5.9-45
func TestTheVectorsAServerTakes(t *testing.T) {
	d := richDesk(t)
	var v struct {
		Rich []struct {
			Name   string          `json:"name"`
			Rich   json.RawMessage `json:"rich"`
			Plain  *string         `json:"plain"`
			Status int             `json:"status"`
		} `json:"rich"`
		Links []struct {
			Name string  `json:"name"`
			URL  string  `json:"url"`
			Host *string `json:"host"`
		} `json:"links"`
		Images []struct {
			Name    string  `json:"name"`
			Data    []byte  `json:"data"`
			Problem *string `json:"problem"`
		} `json:"images"`
	}
	testutil.Vectors(t, "messages", &v)
	for _, c := range v.Rich {
		body := "Hello"
		if c.Plain != nil {
			body = *c.Plain
		}
		r := d.answer(body, map[string]any{"user": "lea", "rich": c.Rich})
		if r.StatusCode != c.Status {
			t.Errorf("%s: %d %s", c.Name, r.StatusCode, r.body)
		}
		if c.Status != 201 {
			continue
		}
		var given struct {
			Rich any `json:"rich"`
		}
		r.json(t, &given)
		var sent any
		if err := json.Unmarshal(c.Rich, &sent); err != nil || !reflect.DeepEqual(given.Rich, sent) {
			t.Errorf("%s: given %v", c.Name, given.Rich)
		}
		d.answer(body+" ", map[string]any{"user": "lea", "rich": c.Rich}).problem(t, 400, "bad_request")
	}
	for _, c := range v.Links {
		r := d.answer("Hello", map[string]any{"user": "lea", "actions": []any{map[string]any{"kind": "link", "url": c.URL}}})
		if (r.StatusCode == 201) != (c.Host != nil) || r.StatusCode != 201 && r.StatusCode != 400 {
			t.Errorf("%s: %d %s", c.Name, r.StatusCode, r.body)
		}
	}
	for _, c := range v.Images {
		_, err := d.s.KeepMessageImage(context.Background(), c.Data)
		if c.Problem == nil && err != nil || c.Problem != nil && *c.Problem == "animated" && err == nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
}

// L-5.9-11, L-5.9-24
func TestAWholeMessage(t *testing.T) {
	d := richDesk(t)
	picture := pictures(t)["A PNG"]
	sha := lantern.SHA256Hex(picture)
	l := d.hello("et_lea").Limits
	if fmt.Sprint(l.MessageLevels) != "[quiet info important]" || fmt.Sprint(l.MessageDisplays) != "[list brief banner poster]" ||
		*l.MessageRich != 32 || *l.MessageImage != 512<<10 || len(l.MessageActions) != 6 || !*l.MessageViews {
		t.Errorf("announced: %+v", l)
	}
	if r := d.put("et_ada", picture, sha); r.StatusCode != 204 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	parts := map[string]any{"display": "poster", "rich": blocks(), "image": map[string]any{"sha256": sha},
		"actions": []any{opens("open_title", lumen), yesNo()}}
	d.message(d.answer(plain, with(parts, map[string]any{"user": "lea", "level": "important", "expires": later})), 201)
	mine := d.messages("et_lea").Items[0]
	if *mine.Display != "poster" || *mine.Level != "important" || !reflect.DeepEqual(mine.Rich, blocks()) {
		t.Errorf("given: %+v", mine)
	}
	if want := (lantern.MessageImage{URL: "/api/lantern/v1/messages/images/" + sha, SHA256: sha, Type: "image/png", Width: 128, Height: 72,
		Size: int64(len(picture))}); mine.Image == nil || !reflect.DeepEqual(*mine.Image, want) {
		t.Errorf("its image: %+v", mine.Image)
	}
	if first := lantern.ReadButton(mine.Actions[0]); first.Name != "Lumen Drift" || first.TitleID != lumen || !reflect.DeepEqual(mine.Actions[1], yesNo()) {
		t.Errorf("its buttons: %+v", mine.Actions)
	}
	// nothing beyond a text is an account's to write: ignored
	own := d.message(d.write("et_lea", plain, with(parts, map[string]any{"level": "quiet"})), 201)
	if own.Level != nil || own.Display != nil || own.Rich != nil || own.Image != nil || own.Actions != nil {
		t.Errorf("an account's: %+v", own)
	}
}

// L-5.9-26, L-5.9-33, L-5.9-45, L-5.9-46, L-5.9-49: 400, and nothing is written
func TestAPartRefused(t *testing.T) {
	d := richDesk(t)
	for _, bad := range []string{
		`{"display":"popup"}`, `{"display":["list"]}`, `{"display":"banner"}`, `{"display":"poster"}`,
		`{"level":"quiet","display":"brief"}`, `{"level":"quiet","display":"banner","expires":"` + later + `"}`, `{"level":["quiet"]}`,
		`{"rich":"Hello"}`, `{"rich":[]}`, `{"rich":["Hello"]}`,
		`{"rich":[{"kind":"heading","runs":[{"text":"Hello","bold":1}]}]}`, `{"rich":[{"kind":"heading","runs":[{"text":"Hello","bold":null}]}]}`,
		`{"rich":[{"kind":"heading","runs":[{"text":"He\tllo"}]}]}`, `{"rich":[{"kind":"heading","runs":[{"text":"Hello"},{"text":""}]}]}`,
		`{"rich":[{"kind":"paragraph","runs":[{"text":"Another"}]}]}`, `{"rich":[{"kind":"table","runs":[{"text":"Hello"}]}]}`,
		`{"rich":[{"kind":"list","items":[{"runs":[{"text":" "}]}]}]}`,
		`{"image":{"sha256":"` + strings.Repeat("0", 64) + `"}}`, `{"image":{"sha256":"zz"}}`, `{"image":"` + strings.Repeat("0", 64) + `"}`,
		`{"actions":[]}`, `{"actions":["link"]}`, `{"actions":[{"kind":"run","command":"reboot"}]}`,
		`{"actions":[{"kind":"open_title","platform":"switch","title_id":"zz"}]}`, `{"actions":[{"kind":"open_title","title_id":"` + lumen + `"}]}`,
		`{"actions":[{"kind":"get_title","platform":"switch","title_id":"` + lumen + `","app_id":"zz"}]}`,
		`{"actions":[{"kind":"open_homebrew","platform":"switch","homebrew":"../x"}]}`, `{"actions":[{"kind":"open_screen","screen":"store"}]}`,
		`{"actions":[{"kind":"link","url":"https://example.org/","label":"` + strings.Repeat("é", 41) + `"}]}`,
		`{"actions":[{"kind":"link","url":"https://example.org/","label":"a\nb"}]}`, `{"actions":[{"kind":"link","url":"https://example.org/","label":""}]}`,
		`{"actions":[{"kind":"answer","choices":[{"id":"yes","label":"x"}]}]}`,
		`{"actions":[{"kind":"answer","choices":[{"id":"yes","label":"x"},{"id":"yes","label":"y"}]}]}`,
		`{"actions":[{"kind":"answer","choices":[{"id":"Yes","label":"x"},{"id":"no","label":"y"}]}]}`,
		`{"targeted":true}`, `{"targets":[]}`, `{"targeted":null}`,
	} {
		if r := d.answer("Hello", with(object(t, bad), map[string]any{"user": "lea"})); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", bad, r.StatusCode, r.body)
		}
	}
	open := opens("open_title", lumen)
	for name, actions := range map[string][]any{"four buttons": {open, open, open, open}, "two answers": {yesNo(), yesNo()}} {
		if r := d.answer("Hello", map[string]any{"user": "lea", "actions": actions}); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	if n := *d.messages("et_lea").Total; n != 0 {
		t.Errorf("%d written", n)
	}
	d.message(d.answer("Hello", map[string]any{"user": "lea", "display": nil, "rich": nil, "image": nil, "actions": nil}), 201)
	get := lantern.Button{Kind: "get_title", Platform: "switch", TitleID: lumen, AppID: "0100AB1200010800"}.MessageAction()
	d.message(d.answer("Hello", map[string]any{"user": "lea", "actions": []any{get}}), 201)
}

// L-5.9-24, L-5.9-25: refused, and left out of what was written before
func TestAPartTurnedOff(t *testing.T) {
	d, ctx := richDesk(t), context.Background()
	picture := pictures(t)["A PNG"]
	image, err := d.s.KeepMessageImage(ctx, picture)
	if err != nil {
		t.Fatal(err)
	}
	asked, err := d.s.WriteMessage(ctx, server.MessageDraft{User: "lea", Body: plain, Display: "brief", Rich: blocks(), Image: image,
		Actions: []lantern.MessageAction{yesNo(), opens("open_title", lumen)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.s.WriteMessage(ctx, server.MessageDraft{User: "lea", Body: "Later", Level: "quiet"}); err != nil {
		t.Fatal(err)
	}
	set := func(parts server.MessageParts) {
		t.Helper()
		if err := d.s.SetMessageParts(ctx, parts); err != nil {
			t.Fatal(err)
		}
	}
	set(server.MessageParts{Quiet: true, Rich: 1, Actions: []string{"open_title"}, Displays: []string{"list"}})
	page := d.messages("et_lea")
	if whole := page.Items[1]; *page.Items[0].Level != "quiet" || kindsOf(whole.Actions) != "open_title" || whole.Display != nil || whole.Rich != nil || whole.Image != nil {
		t.Errorf("some parts off: %+v", whole)
	}
	d.json("et_lea", "PUT", "/messages/"+asked.ID+"/answer", map[string]any{"schema": 1, "choice": "yes"}).problem(t, 400, "bad_request")
	set(server.MessageParts{})
	page = d.messages("et_lea")
	if *page.Items[0].Level != "info" || page.Items[1].Actions != nil || page.UnreadQuiet != nil {
		t.Errorf("all off: %+v", page)
	}
	if l := d.hello("et_lea").Limits; l.MessageLevels != nil || l.MessageDisplays != nil || l.MessageActions != nil || l.MessageRich != nil || l.MessageImage != nil || l.MessageViews != nil {
		t.Errorf("announced: %+v", l)
	}
	d.as("et_lea", "GET", "/messages/images/"+image, nil).problem(t, 404, "not_found")
	d.put("et_ada", picture, image).problem(t, 404, "not_found")
	for name, part := range map[string]any{"level": "quiet", "display": "list", "rich": blocks(), "image": map[string]any{"sha256": image}, "actions": []any{yesNo()}} {
		if r := d.answer(plain, map[string]any{"user": "lea", name: part}); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	if a := d.account("et_lea"); a.Views != nil || a.Totals.UnreadQuiet != nil {
		t.Errorf("the account: %+v", a)
	}
	var problem *server.Problem
	if _, err := d.s.KeepMessageImage(ctx, picture); !errors.As(err, &problem) || problem.Status != 404 {
		t.Errorf("an image: %v", err)
	}
	if err := d.s.SetMessageParts(ctx, server.MessageParts{Rich: 65}); err == nil {
		t.Error("65 blocks")
	}
}

// L-5.9-9, L-5.9-10
func TestAMessageWithPartsSentAgain(t *testing.T) {
	d := richDesk(t)
	draft := d.draft("Hello", map[string]any{"user": "lea", "actions": []any{yesNo()}})
	send := func(more map[string]any) response {
		return d.json("et_ada", "POST", "/admin/messages", with(draft, more))
	}
	made := d.message(send(nil), 201)
	extra := yesNo()
	extra.Extra["unknown"] = json.RawMessage("1")
	if again := d.message(send(map[string]any{"actions": []any{extra}}), 200); again.ID != made.ID {
		t.Errorf("%s, not %s", again.ID, made.ID)
	}
	send(map[string]any{"actions": []any{opens("open_title", lumen)}}).problem(t, 409, "conflict")
	send(map[string]any{"actions": nil}).problem(t, 409, "conflict")
}

func TestAQuietMessage(t *testing.T) {
	d := newDesk(t, server.Options{MessageParts: server.AllMessageParts(), Events: &server.EventOptions{Heartbeat: 5, Wait: 30}})
	w := &watch{keep: d.keep}
	stream, _ := w.ready("et_lea", "/events")
	d.message(d.answer("Loud", map[string]any{"user": "lea"}), 201)
	stream.until("message")
	quiet := d.message(d.answer("Quiet", map[string]any{"user": "lea", "level": "quiet"}), 201)
	if got, want := stream.until("message").data, fmt.Sprintf(`{"from":"server","id":%q,"level":"quiet","schema":1,"unread":2,"unread_quiet":1}`, quiet.ID); got != want {
		t.Errorf("%s, not %s", got, want)
	}
	if page := d.messages("et_lea"); page.Unread != 2 || *page.UnreadQuiet != 1 {
		t.Errorf("%d, %d", page.Unread, *page.UnreadQuiet)
	}
	if totals := d.account("et_lea").Totals; *totals.Unread != 2 || *totals.UnreadQuiet != 1 {
		t.Errorf("%+v", totals)
	}
}

// L-5.9-20: of a game in the library or not alike; the text and the other buttons stay
func TestARatingCapHidesTheButtonsOfAGame(t *testing.T) {
	d := richDesk(t)
	d.pair("et_child", "lea", everyday, server.IssueOptions{RatingCap: strict(3)})
	screen := lantern.Button{Kind: "open_screen", Screen: "updates"}.MessageAction()
	d.message(d.answer("Hello", map[string]any{"user": "lea", "actions": []any{opens("open_title", lumen), opens("get_title", nowhere), screen}}), 201)
	d.message(d.answer("Alone", map[string]any{"user": "lea", "actions": []any{opens("open_title", lumen)}}), 201)
	items := d.messages("et_child").Items
	if kindsOf(items[1].Actions) != "open_screen" || items[0].Actions != nil || items[0].Body != "Alone" {
		t.Errorf("%+v", items)
	}
	if items := d.messages("et_lea").Items; len(items[1].Actions) != 3 {
		t.Errorf("without a cap: %+v", items[1])
	}
}

// L-5.9-36, L-5.9-37, L-5.9-39
func TestAnImageIsForWhoSeesAMessageWithIt(t *testing.T) {
	d, all := richDesk(t), pictures(t)
	picture := all["A PNG"]
	sha := lantern.SHA256Hex(picture)
	d.put("et_lea", picture, sha).problem(t, 403, "forbidden")
	d.put("et_ada", picture, strings.Repeat("0", 64)).problem(t, 400, "bad_request")
	d.put("et_ada", picture, "image.png").problem(t, 404, "not_found")
	for _, data := range [][]byte{all["An animated PNG"], all["Cut short"], picture[:len(picture)-12], []byte("GIF89a")} {
		d.put("et_ada", data, lantern.SHA256Hex(data)).problem(t, 400, "bad_request")
	}
	large := append(slices.Clone(picture), make([]byte, 512<<10)...)
	d.put("et_ada", large, lantern.SHA256Hex(large)).problem(t, 413, "too_large")
	if r := d.put("et_ada", picture, sha); r.StatusCode != 204 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	get := func(token string, headers ...string) response {
		return d.as(token, "GET", "/messages/images/"+sha, nil, headers...)
	}
	get("et_lea").problem(t, 404, "not_found")
	if r := get("et_ada"); r.StatusCode != 200 {
		t.Errorf("an administrator: %d", r.StatusCode)
	}
	said := d.message(d.answer("Hello", map[string]any{"user": "lea", "image": map[string]any{"sha256": sha}}), 201)
	d.json("et_lea", "PATCH", "/account", map[string]any{"schema": 1, "views": true})
	r := get("et_lea")
	if r.StatusCode != 200 || !slices.Equal(r.body, picture) || r.Header.Get("Content-Type") != "image/png" ||
		r.Header.Get("Cache-Control") != "private, max-age=31536000, immutable" {
		t.Errorf("%d %v", r.StatusCode, r.Header)
	}
	if again := get("et_lea", "If-None-Match", r.Header.Get("ETag")); again.StatusCode != http.StatusNotModified || again.Header.Get("Cache-Control") != r.Header.Get("Cache-Control") {
		t.Errorf("again: %d %v", again.StatusCode, again.Header)
	}
	if head := d.as("et_lea", "HEAD", "/messages/images/"+sha, nil); head.StatusCode != 200 || head.ContentLength != int64(len(picture)) || len(head.body) != 0 {
		t.Errorf("HEAD: %d %v", head.StatusCode, head.Header)
	}
	get("et_noa").problem(t, 404, "not_found") // not of its view
	d.pair("et_phone", "noa", []string{"library"}, server.IssueOptions{})
	get("et_phone").problem(t, 403, "forbidden")
	if lea := d.recipients(said.ID)["lea"]; !*lea.Views || lea.Seen != nil { // reading an image is no view
		t.Errorf("%+v", lea)
	}
	d.as("et_lea", "DELETE", "/messages/"+said.ID, nil)
	get("et_lea").problem(t, 404, "not_found")
	if r := get("et_ada"); r.StatusCode != 200 {
		t.Errorf("an administrator: %d", r.StatusCode)
	}
	d.as("et_ada", "DELETE", "/admin/users/lea?confirm=lea", nil)
	get("et_ada").problem(t, 404, "not_found") // erased with its last message
	// one that no message names stays for a day
	d.put("et_ada", picture, sha)
	d.clk.advance(23 * time.Hour)
	d.messages("et_noa")
	if r := get("et_ada"); r.StatusCode != 200 {
		t.Errorf("within a day: %d", r.StatusCode)
	}
	d.clk.advance(2 * time.Hour)
	d.messages("et_noa")
	get("et_ada").problem(t, 404, "not_found")
}

// L-5.9-46
func TestAnAnswer(t *testing.T) {
	d := richDesk(t)
	d.pair("et_phone", "lea", everyday, server.IssueOptions{})
	said := d.message(d.answer("Does it work?", map[string]any{"everyone": true, "actions": []any{yesNo()}}), 201)
	text := d.message(d.answer("Hello", map[string]any{"user": "lea"}), 201)
	choose := func(token, id string, choice any) response {
		return d.json(token, "PUT", "/messages/"+id+"/answer", map[string]any{"schema": 1, "choice": choice})
	}
	for token, choice := range map[string]string{"et_lea": "yes", "et_phone": "yes"} {
		if r := choose(token, said.ID, choice); r.StatusCode != 204 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
	}
	choose("et_phone", said.ID, "no")
	for _, token := range []string{"et_lea", "et_phone"} {
		if got := lantern.ReadButton(d.messages(token).Items[1].Actions[0]); got.Chosen != "no" {
			t.Errorf("%s: %+v", token, got)
		}
	}
	if got := lantern.ReadButton(d.messages("et_noa").Items[0].Actions[0]); got.Chosen != "" {
		t.Errorf("noa: %+v", got)
	}
	choose("et_lea", said.ID, "maybe").problem(t, 400, "bad_request")
	choose("et_lea", said.ID, 3).problem(t, 400, "bad_request")
	choose("et_lea", text.ID, "yes").problem(t, 400, "bad_request")
	choose("et_noa", text.ID, "yes").problem(t, 404, "not_found")
	var all lantern.AdminMessages
	d.as("et_ada", "GET", "/admin/messages", nil).json(t, &all)
	if got := lantern.ReadButton(all.Items[1].Actions[0]); got.Chosen != "" {
		t.Errorf("the administrators' side: %+v", got)
	}
	to := d.recipients(said.ID)
	if a := to["lea"].Answer; a == nil || a.Choice != "no" || a.Time != "2026-12-04T12:00:00Z" || to["noa"].Answer != nil {
		t.Errorf("%+v", to)
	}
}

// L-5.9-53, L-5.9-57, L-5.9-58, L-5.9-59
func TestWhatWasSeenIsForWhoAgrees(t *testing.T) {
	d := richDesk(t)
	said := d.message(d.answer("Hello", map[string]any{"everyone": true}), 201).ID
	mine := d.message(d.write("et_lea", "Mine", nil), 201).ID
	seen := func(want int, more map[string]any, ids ...string) {
		t.Helper()
		doc := with(map[string]any{"schema": 1, "seen": append([]string{}, ids...)}, more)
		if r := d.json("et_lea", "POST", "/messages/read", doc); r.StatusCode != want {
			t.Errorf("seen %v: %d %s", ids, r.StatusCode, r.body)
		}
	}
	share := func(views any) response {
		return d.json("et_lea", "PATCH", "/account", map[string]any{"schema": 1, "views": views})
	}
	is := func(what string, views bool, at string) {
		t.Helper()
		lea := d.recipients(said)["lea"]
		if lea.Views == nil || *lea.Views != views || (lea.Seen == nil) != (at == "") || at != "" && *lea.Seen != at {
			t.Errorf("%s: %+v", what, lea)
		}
	}
	if v := d.account("et_lea").Views; v == nil || *v {
		t.Error("shared by itself")
	}
	seen(204, nil, said)
	is("not agreed", false, "")
	r := share(true)
	r.valid(t, "account")
	var doc lantern.AccountDetails
	if r.json(t, &doc); r.StatusCode != 200 || !*doc.Views {
		t.Errorf("agreed: %s", r.body)
	}
	is("nothing of before", true, "")
	seen(204, nil, said, mine, "m_gone")
	is("seen", true, "2026-12-04T12:00:00Z")
	if d.messages("et_lea").Unread != 1 {
		t.Error("seen is not read")
	}
	seen(400, nil)
	seen(400, nil, slices.Repeat([]string{"m"}, 101)...)
	seen(404, map[string]any{"up_to": "m_gone"}, said)
	seen(204, map[string]any{"up_to": said}, said)
	if d.messages("et_lea").Unread != 0 {
		t.Error("read with what was seen")
	}
	for _, bad := range []any{"yes", nil} {
		share(bad).problem(t, 400, "bad_request")
	}
	share(false)
	share(true)
	is("erased with the agreement", true, "")
	seen(204, nil, said)
	parts := d.s.MessageParts()
	parts.Views = false
	if err := d.s.SetMessageParts(context.Background(), parts); err != nil {
		t.Fatal(err)
	}
	if lea := d.recipients(said)["lea"]; lea.Views != nil || lea.Seen != nil {
		t.Errorf("views off: %+v", lea)
	}
	share(true).problem(t, 403, "forbidden")
	if r := share(false); r.StatusCode != 200 {
		t.Errorf("no: %d", r.StatusCode)
	}
	parts.Views = true
	if err := d.s.SetMessageParts(context.Background(), parts); err != nil {
		t.Fatal(err)
	}
	is("to be asked again", false, "")
}

// L-5.9-59: who removed it as any other, nobody who is gone, and no message of an account
func TestWhomAMessageWentTo(t *testing.T) {
	d := richDesk(t)
	said := d.message(d.answer("Hello", map[string]any{"everyone": true}), 201).ID
	d.as("et_lea", "DELETE", "/messages/"+said, nil)
	d.as("et_ada", "DELETE", "/admin/users/noa?confirm=noa", nil)
	path, users, cursor := "/admin/messages/"+said+"/recipients", []string{}, ""
	for range 3 {
		var page lantern.AdminMessageRecipients
		d.as("et_ada", "GET", path+"?page_size=1"+cursor, nil).json(t, &page)
		users = append(users, page.Items[0].User)
		if page.Next == nil {
			break
		}
		cursor = "&cursor=" + *page.Next
	}
	if !slices.Equal(users, []string{"ada", "lea"}) {
		t.Errorf("%v", users)
	}
	own := d.message(d.write("et_lea", "Mine", nil), 201).ID
	d.as("et_ada", "GET", "/admin/messages/"+own+"/recipients", nil).problem(t, 404, "not_found")
	d.as("et_lea", "GET", path, nil).problem(t, 403, "forbidden")
}

// The client against the server, end to end. L-5.9-27, L-5.9-38, L-5.9-46, L-5.9-56
func TestClientOfRichMessages(t *testing.T) {
	d := richDesk(t)
	d.clk.advance(time.Since(d.clk.now()))
	ctx := context.Background()
	if err := d.accounts.CreateUser(ctx, server.User{Name: "mira", Scopes: append(slices.Clone(everyday), "admin")}); err != nil {
		t.Fatal(err)
	}
	d.pair("et_mira", "mira", append(slices.Clone(everyday), "admin"), server.IssueOptions{})
	c, err := client.New(d.ts.URL, client.Options{Token: "et_mira", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	picture := pictures(t)["A PNG"]
	image, err := c.KeepMessageImage(ctx, picture)
	if err != nil || image != lantern.SHA256Hex(picture) {
		t.Fatal(image, err)
	}
	body, _ := lantern.PlainRich(blocks())
	made, err := c.SendAdminMessage(ctx, client.NewClientID(), body, client.AdminMessageOptions{Everyone: true, Display: "banner", Level: "quiet",
		Expires: time.Now().Add(time.Hour), Rich: blocks(), Image: image, Actions: []lantern.MessageAction{yesNo()}})
	if err == nil {
		t.Fatalf("a quiet banner: %+v", made)
	}
	made, err = c.SendAdminMessage(ctx, client.NewClientID(), body, client.AdminMessageOptions{Everyone: true, Display: "banner",
		Expires: time.Now().Add(time.Hour), Rich: blocks(), Image: image, Actions: []lantern.MessageAction{yesNo()}})
	if err != nil {
		t.Fatal(err)
	}
	last := func() *lantern.Message {
		t.Helper()
		for m, err := range c.Messages(ctx) {
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		t.Fatal("no message")
		return nil
	}
	mine := last()
	if mine.ID != made.ID || mine.Image == nil {
		t.Fatalf("%+v", mine)
	}
	if data, err := c.MessageImage(ctx, *mine.Image); err != nil || !slices.Equal(data, picture) {
		t.Errorf("its image: %d bytes %v", len(data), err)
	}
	if err := c.AnswerMessage(ctx, mine.ID, "yes"); err != nil || lantern.ReadButton(last().Actions[0]).Chosen != "yes" {
		t.Errorf("answered: %v", err)
	}
	if sent, err := c.SaySeen(ctx, mine.ID); err != nil || sent {
		t.Errorf("seen, not agreed: %v %v", sent, err)
	}
	if a, err := c.ShareViews(ctx, true); err != nil || !*a.Views {
		t.Errorf("agreed: %+v %v", a, err)
	}
	if sent, err := c.SaySeen(ctx, mine.ID, mine.ID); err != nil || !sent {
		t.Errorf("seen: %v %v", sent, err)
	}
	to := map[string]*lantern.MessageRecipient{}
	for r, err := range c.AdminMessageRecipients(ctx, mine.ID) {
		if err != nil {
			t.Fatal(err)
		}
		to[r.User] = r
	}
	if m := to["mira"]; m == nil || m.Seen == nil || m.Answer == nil || m.Answer.Choice != "yes" || *to["noa"].Views {
		t.Errorf("%+v", to)
	}
	if page, err := c.AdminMessageRecipientsPage(ctx, mine.ID, 1, ""); err != nil || len(page.Items) != 1 || *page.Total != 4 {
		t.Errorf("%+v %v", page, err)
	}
	if a, err := c.ShareViews(ctx, false); err != nil || *a.Views {
		t.Errorf("no more: %+v %v", a, err)
	}
}
