package server

import (
	"bytes"
	"database/sql"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Found by using renka with a real Synapse and Element.

// Synapse fills a big gap from /state_ids and gives up if a list is null.
func TestStateIDsHasNoNulls(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	id := alice.send(t, room, "x")
	waitFor(t, "message on B", func() bool { return hasEvent(bob.s, id) })
	for _, p := range []string{"state_ids", "state"} {
		var resp map[string]any
		if err := bob.s.fedRequest(t.Context(), "GET", alice.s.cfg.ServerName, "/_matrix/federation/v1/"+p+"/"+pathEscape(room)+"?event_id="+url.QueryEscape(id), nil, &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp) != 2 {
			t.Errorf("%s: %v", p, resp)
		}
		for k, v := range resp {
			if _, ok := v.([]any); !ok {
				t.Errorf("%s: %s is %v, not a list", p, k, v)
			}
		}
	}
}

// The same transaction ID in another room (or for another event type) isn't a retry.
func TestTxnIDsArePerEndpoint(t *testing.T) {
	alice, _ := fedAliceBob(t)
	var rooms []string
	for i := 0; i < 2; i++ {
		_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{})
		rooms = append(rooms, r["room_id"].(string))
	}
	put := func(path string) string {
		t.Helper()
		code, r := alice.do(t, "PUT", csV3+path, map[string]any{"body": "b", "msgtype": "m.text"})
		if code != 200 {
			t.Fatal(path, code, r)
		}
		return r["event_id"].(string)
	}
	a, b := put("/rooms/"+rooms[0]+"/send/m.room.message/1"), put("/rooms/"+rooms[1]+"/send/m.room.message/1")
	if a == b {
		t.Error("message to the second room was swallowed")
	}
	if a != put("/rooms/"+rooms[0]+"/send/m.room.message/1") {
		t.Error("a real retry sent the message twice")
	}
	ra, rb := put("/rooms/"+rooms[0]+"/redact/"+a+"/1"), put("/rooms/"+rooms[1]+"/redact/"+b+"/1")
	if ra == rb || ra != put("/rooms/"+rooms[0]+"/redact/"+a+"/1") {
		t.Error("redactions mixed up")
	}
	for _, typ := range []string{"m.a", "m.b", "m.b"} {
		alice.do(t, "PUT", csV3+"/sendToDevice/"+typ+"/1", map[string]any{"messages": map[string]any{alice.id: map[string]any{"*": map[string]any{}}}})
	}
	var n int
	alice.s.db.QueryRow("SELECT COUNT(*) FROM to_device WHERE user_id = ?", alice.id).Scan(&n)
	if n != 2 {
		t.Errorf("%d to-device messages, want 2", n)
	}
}

func TestReceiptsDontMoveBack(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	var ids []string
	for i := 0; i < 4; i++ {
		ids = append(ids, alice.send(t, room, "m"))
	}
	waitFor(t, "messages on B", func() bool { return hasEvent(bob.s, ids[3]) })
	read := func(typ, id string) {
		t.Helper()
		if code, r := bob.do(t, "POST", csV3+"/rooms/"+room+"/read_markers", map[string]any{typ: id}); code != 200 {
			t.Fatal(code, r)
		}
	}
	at := func(s *Server, typ string) (id string) {
		s.db.QueryRow("SELECT event_id FROM receipts WHERE room_id = ? AND user_id = ? AND type = ?", room, bob.id, typ).Scan(&id)
		return id
	}
	for _, i := range []int{1, 3, 0} {
		for _, typ := range []string{"m.read", "m.read.private", "m.fully_read"} {
			read(typ, ids[i])
		}
	}
	if at(bob.s, "m.read") != ids[3] || at(bob.s, "m.read.private") != ids[3] {
		t.Error("receipt moved back")
	}
	if _, r := bob.do(t, "GET", csV3+"/user/"+bob.id+"/rooms/"+room+"/account_data/m.fully_read", nil); r["event_id"] != ids[3] {
		t.Errorf("read marker moved back: %v", r)
	}
	if n, _ := bob.s.unreadCounts(bob.s.db, room, bob.id, 0, bob.s.committed.Load()); n != 0 {
		t.Errorf("%d unread", n)
	}
	// and from another server
	waitFor(t, "receipt on A", func() bool { return at(alice.s, "m.read") == ids[3] })
	bob.s.queueReceiptEDU(room, bob.id, ids[0], nowMS())
	bob.s.kickSender()
	time.Sleep(300 * time.Millisecond)
	if at(alice.s, "m.read") != ids[3] {
		t.Error("remote receipt moved back")
	}
}

func TestUnreadFollowsPushRules(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	msg := func(c map[string]any) string {
		t.Helper()
		c["msgtype"], c["body"] = "m.text", "hi"
		code, r := alice.do(t, "PUT", csV3+"/rooms/"+room+"/send/m.room.message/"+randString(8), c)
		if code != 200 {
			t.Fatal(code, r)
		}
		id := r["event_id"].(string)
		waitFor(t, "message on B", func() bool { return hasEvent(bob.s, id) })
		return id
	}
	want := func(what string, notif, highlight int) {
		t.Helper()
		for i := 0; i < 2; i++ { // the second time from the cache
			_, r := bob.do(t, "GET", csV3+"/sync", nil)
			j := r["rooms"].(map[string]any)["join"].(map[string]any)[room].(map[string]any)["unread_notifications"].(map[string]any)
			if toInt(j["notification_count"], -1) != int64(notif) || toInt(j["highlight_count"], -1) != int64(highlight) {
				t.Errorf("%s: %v, want %d/%d", what, j, notif, highlight)
			}
		}
	}
	rule := func(method, path string, body any) {
		t.Helper()
		if code, r := bob.do(t, method, csV3+"/pushrules/global/"+path, body); code != 200 {
			t.Fatal(code, r)
		}
	}
	msg(map[string]any{})
	want("plain", 1, 0)
	at := msg(map[string]any{"m.mentions": map[string]any{"room": true}})
	want("@room", 2, 1)
	msg(map[string]any{"m.mentions": map[string]any{"user_ids": []string{bob.id}}})
	want("mention", 3, 2)
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/redact/"+at+"/r", map[string]any{})
	waitFor(t, "redaction on B", func() bool {
		var x int
		return bob.s.db.QueryRow("SELECT 1 FROM events WHERE event_id = ? AND redacted_because IS NOT NULL", at).Scan(&x) == nil
	})
	want("redacted", 2, 1)
	rule("PUT", "room/"+room, map[string]any{"actions": []any{}}) // Element: mentions only
	want("mentions only", 1, 1)
	mute := map[string]any{"actions": []any{}, "conditions": []any{map[string]any{"kind": "event_match", "key": "room_id", "pattern": room}}}
	rule("PUT", "override/"+room, mute)
	want("muted", 0, 0)
	msg(map[string]any{})
	want("muted, new message", 0, 0)
	rule("DELETE", "override/"+room, nil)
	rule("DELETE", "room/"+room, nil)
	want("unmuted", 3, 1)
}

// Going on from the cached count must agree with counting from scratch, also
// over more than one batch.
func TestUnreadManyMessages(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	s := bob.s
	base := s.committed.Load()
	total := 2*unreadBatch + 7
	err := s.write(func(tx *sql.Tx) error {
		for i := 0; i < total; i++ {
			if _, err := tx.Exec(`INSERT INTO events (stream, event_id, room_id, type, sender, content, origin_ts, hidden)
				VALUES (?,?,?,'m.room.message',?,'{"msgtype":"m.text","body":"x"}',0,0)`, s.nextFor(change{room: room}), fmt.Sprint("$many", i), room, alice.id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cur := s.committed.Load()
	for _, up := range []int64{cur - 600, cur, cur - 600, cur} {
		if n, _ := s.unreadCounts(s.db, room, bob.id, base, up); int64(n) != int64(total)-(cur-up) {
			t.Errorf("up to %d: %d", cur-up, n)
		}
	}
}

func TestThumbnailOrientation(t *testing.T) {
	alice, _ := fedAliceBob(t)
	red, blue := color.RGBA{255, 0, 0, 255}, color.RGBA{0, 0, 255, 255}
	img := image.NewRGBA(image.Rect(0, 0, 1000, 500)) // red, with a blue top left corner
	for y := 0; y < 500; y++ {
		for x := 0; x < 1000; x++ {
			c := red
			if x < 500 && y < 250 {
				c = blue
			}
			img.SetRGBA(x, y, c)
		}
	}
	var plain bytes.Buffer
	jpeg.Encode(&plain, img, nil)
	// where the top left corner ends up
	corner := map[int]string{1: "tl", 2: "tr", 3: "br", 4: "bl", 5: "tl", 6: "tr", 7: "br", 8: "bl"}
	for o := 1; o <= 8; o++ {
		for _, tiff := range []string{
			"MM\x00\x2a\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00" + string(rune(o)) + "\x00\x00\x00\x00\x00\x00",
			"II\x2a\x00\x08\x00\x00\x00\x01\x00\x12\x01\x03\x00\x01\x00\x00\x00" + string(rune(o)) + "\x00\x00\x00\x00\x00\x00\x00",
		} {
			seg := "Exif\x00\x00" + tiff
			data := append([]byte{0xFF, 0xD8, 0xFF, 0xE1, 0, byte(len(seg) + 2)}, seg...)
			data = append(data, plain.Bytes()[2:]...)
			mxc := upload(t, alice, "image/jpeg", data)
			for _, method := range []string{"scale", "crop"} {
				req := httptest.NewRequest("GET", "/_matrix/client/v1/media/thumbnail/"+strings.TrimPrefix(mxc, "mxc://")+"?width=320&height=240&method="+method, nil)
				req.Header.Set("Authorization", "Bearer "+alice.token)
				w := httptest.NewRecorder()
				alice.h.ServeHTTP(w, req)
				th, err := jpeg.Decode(w.Body)
				if err != nil {
					t.Fatal(o, method, w.Code, err)
				}
				b := th.Bounds()
				if method == "crop" {
					if b.Dx() != 320 || b.Dy() != 320 {
						t.Errorf("orientation %d: crop is %v", o, b)
					}
				} else if (b.Dy() > b.Dx()) != (o >= 5) || b.Dx() > 320 || b.Dy() > 240 {
					t.Errorf("orientation %d: scaled to %v", o, b)
				}
				got := ""
				for name, p := range map[string]image.Point{"tl": {b.Dx() / 8, b.Dy() / 8}, "tr": {b.Dx() * 7 / 8, b.Dy() / 8},
					"bl": {b.Dx() / 8, b.Dy() * 7 / 8}, "br": {b.Dx() * 7 / 8, b.Dy() * 7 / 8}} {
					if r, _, bl, _ := th.At(p.X, p.Y).RGBA(); bl > r {
						got += name
					}
				}
				if got != corner[o] {
					t.Errorf("orientation %d %s: corner at %q, want %q", o, method, got, corner[o])
				}
			}
		}
	}
	for _, bad := range []string{"", "\xff\xd8", "\xff\xd8\xff\xe1\x00\x01", "\xff\xd8\xff\xe1\x00\x0aExif\x00\x00MM", "\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00\x2a\xff\xff\xff\xff"} {
		if o := jpegOrientation(strings.NewReader(bad)); o != 1 {
			t.Errorf("%q: %d", bad, o)
		}
	}
}

// Reactions and threads from before we joined, page by page.
func TestRelationsOnBackfilledHistory(t *testing.T) {
	alice, bob := fedAliceBob(t)
	_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat"})
	room := r["room_id"].(string)
	root, root2 := alice.send(t, room, "root"), alice.send(t, room, "another root")
	for i, id := range []string{root, root, root, root2} {
		alice.do(t, "PUT", csV3+"/rooms/"+room+"/send/m.room.message/"+fmt.Sprint("t", i), map[string]any{"msgtype": "m.text", "body": "r",
			"m.relates_to": map[string]any{"rel_type": "m.thread", "event_id": id}})
	}
	if code, r := bob.do(t, "POST", csV3+"/join/"+url.PathEscape(room)+"?server_name="+alice.s.cfg.ServerName, map[string]any{}); code != 200 {
		t.Fatal(code, r)
	}
	bob.do(t, "GET", csV3+"/rooms/"+room+"/messages?dir=b&limit=100", nil)
	pages := func(path string) (n int) {
		t.Helper()
		seen := map[string]bool{}
		from := ""
		for i := 0; i < 10; i++ {
			code, r := bob.do(t, "GET", "/_matrix/client/v1/rooms/"+room+path+from, nil)
			if code != 200 {
				t.Fatal(code, r)
			}
			for _, e := range r["chunk"].([]any) {
				id := e.(map[string]any)["event_id"].(string)
				if seen[id] {
					t.Fatalf("%s: %s twice", path, id)
				}
				seen[id] = true
			}
			next, _ := r["next_batch"].(string)
			if next == "" {
				break
			}
			from = "&from=" + next
		}
		return len(seen)
	}
	for _, dir := range []string{"b", "f"} {
		if n := pages("/relations/" + root + "?limit=1&dir=" + dir); n != 3 {
			t.Errorf("dir=%s: %d relations, want 3", dir, n)
		}
	}
	if n := pages("/threads?limit=1"); n != 2 {
		t.Errorf("%d threads, want 2", n)
	}
}
