package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Regression tests for bugs found by reading through the code.

const csV3 = "/_matrix/client/v3"

func fedAliceBob(t *testing.T) (alice, bob fedUser) {
	a, b, ha, hb := fedPair(t)
	aid, at := addUser(t, a, "alice")
	bid, bt := addUser(t, b, "bob")
	return fedUser{a, ha, aid, at}, fedUser{b, hb, bid, bt}
}

func (u fedUser) event(t *testing.T, room, id string) (int, map[string]any) {
	t.Helper()
	return u.do(t, "GET", csV3+"/rooms/"+room+"/event/"+id, nil)
}

// forge signs an event of u's server like the stored event `base`, changed by
// edit, and sends it to `to` straight away. It is not stored on u's server.
func (u fedUser) forge(t *testing.T, to *Server, base string, edit func(pdu map[string]any)) string {
	t.Helper()
	sp, err := loadPDU(u.s.db, base)
	if err != nil || sp == nil {
		t.Fatal("no base event", err)
	}
	v, _ := decodeJSONNumbers([]byte(sp.pdu))
	pdu := without(v.(map[string]any), "signatures", "hashes")
	pdu["prev_events"] = []any{base}
	pdu["depth"] = json.Number(fmt.Sprint(sp.ev.Depth + 1))
	edit(pdu)
	r, _ := rulesFor(roomVersion(u.s.db, sp.ev.RoomID))
	id, err := hashAndSign(r, pdu, u.s.cfg.ServerName, u.s.fedKey)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"origin": u.s.cfg.ServerName, "origin_server_ts": nowMS(), "pdus": []any{pdu}, "edus": []any{}}
	if err := u.s.fedRequest(context.Background(), "PUT", to.cfg.ServerName, "/_matrix/federation/v1/send/"+randString(8), body, nil); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRemoteRedactions(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	body := func(u fedUser, id string) any {
		_, e := u.event(t, room, id)
		c, _ := e["content"].(map[string]any)
		return c["body"]
	}
	redact := func(u fedUser, id string) string {
		code, r := u.do(t, "PUT", csV3+"/rooms/"+room+"/redact/"+id+"/"+randString(6), map[string]any{})
		if code != 200 {
			t.Fatal("redact", code, r)
		}
		return r["event_id"].(string)
	}
	// the author's own, and a moderator's of someone else's message
	for _, by := range []fedUser{bob, alice} {
		m := bob.send(t, room, "secret")
		waitFor(t, "message", func() bool { return hasEvent(alice.s, m) })
		red := redact(by, m)
		for _, u := range []fedUser{alice, bob} {
			waitFor(t, "redaction", func() bool { return hasEvent(u.s, red) })
			if got := body(u, m); got != nil {
				t.Errorf("redacted by %s, %s still sees %v", by.id, u.id, got)
			}
			if sp, _ := loadPDU(u.s.db, m); strings.Contains(sp.pdu, "secret") {
				t.Errorf("the PDU on %s still has the content", u.id)
			}
		}
	}

	// other servers name the target only at the top level (room version 10)
	m := bob.send(t, room, "secret")
	waitFor(t, "message", func() bool { return hasEvent(alice.s, m) })
	red := bob.forge(t, alice.s, m, func(p map[string]any) {
		p["type"], p["redacts"], p["content"] = "m.room.redaction", m, map[string]any{}
	})
	if got := body(alice, m); got != nil {
		t.Errorf("top-level redacts ignored: %v", got)
	}
	if _, e := alice.event(t, room, red); e["redacts"] != m {
		t.Errorf("clients don't learn the target: %v", e)
	}

	// no power and another server's user: the event is kept but does nothing
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.power_levels/", map[string]any{"users": map[string]any{alice.id: 100}})
	ma := alice.send(t, room, "stays")
	waitFor(t, "message", func() bool { return hasEvent(bob.s, ma) })
	red = bob.forge(t, alice.s, ma, func(p map[string]any) {
		p["type"], p["redacts"], p["content"] = "m.room.redaction", ma, map[string]any{}
		p["sender"] = bob.id
		p["auth_events"] = authIDsOf(alice.s, room, bob.id)
	})
	if !hasEvent(alice.s, red) {
		t.Error("the redaction event itself should be accepted")
	}
	if got := body(alice, ma); got != "stays" {
		t.Errorf("redaction without the power to applied: %v", got)
	}
}

// Redacting these would change who may do what, so a moderator who can't
// change them must not be able to redact them either.
func TestRedactionCantChangeRules(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	acl := map[string]any{"allow": []any{"*"}, "deny": []any{"evil.example"}}
	for typ, content := range map[string]map[string]any{
		"m.room.server_acl": acl,
		"m.room.power_levels": {"invite": 100, "redact": 50, "users": map[string]any{alice.id: 100, bob.id: 50},
			"events": map[string]any{"m.room.power_levels": 100}},
	} {
		code, r := alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/"+typ+"/", content)
		if code != 200 {
			t.Fatal(typ, code, r)
		}
		id := r["event_id"].(string)
		waitFor(t, typ, func() bool { return hasEvent(bob.s, id) })
		if code, _ := bob.do(t, "PUT", csV3+"/rooms/"+room+"/redact/"+id+"/"+randString(5), map[string]any{}); code != 403 {
			t.Errorf("redacting %s: %d, want 403", typ, code)
		}
		bob.forge(t, alice.s, id, func(p map[string]any) {
			delete(p, "state_key")
			p["type"], p["sender"], p["redacts"], p["content"] = "m.room.redaction", bob.id, id, map[string]any{}
			p["auth_events"] = authIDsOf(alice.s, room, bob.id)
		})
		if e, _ := getEvent(alice.s.db, id); e.RedactedBecause != nil {
			t.Errorf("remote redaction of %s took effect", typ)
		}
	}
}

// Two kicks close together must not leave the senders restarting each other.
func TestSenderSettles(t *testing.T) {
	alice, _ := fedAliceBob(t)
	s := alice.s
	s.db.Exec("INSERT INTO rooms (room_id, version, creator, published, created_ts, federated) VALUES ('!x:y', '10', '@a:y', 0, 0, 1)")
	s.db.Exec("INSERT INTO memberships (room_id, user_id, membership, stream) VALUES ('!x:y', ?, 'join', 1)", alice.id)
	for i := 0; i < 40; i++ {
		d := fmt.Sprintf("s%d.invalid", i) // up to date, nothing to send
		s.db.Exec("INSERT INTO memberships (room_id, user_id, membership, stream) VALUES ('!x:y', '@u:'||?, 'join', 1)", d)
		s.db.Exec("INSERT INTO fed_destinations (server, last_stream, retry_at, backoff) VALUES (?, ?, 0, 0)", d, s.committed.Load())
	}
	if n := len(s.destinations()); n != 40 {
		t.Fatalf("%d destinations", n)
	}
	for i := 0; i < 5; i++ {
		s.kickSender()
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(time.Second)
	for i := 0; i < 50; i++ {
		s.fedOut.mu.Lock()
		n := len(s.fedOut.running)
		s.fedOut.mu.Unlock()
		if n > 0 {
			t.Fatalf("%d senders still running with nothing to send", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// authIDsOf are the current auth events for a message of uid.
func authIDsOf(s *Server, room, uid string) []any {
	var out []any
	for _, k := range [][2]string{{"m.room.create", ""}, {"m.room.power_levels", ""}, {"m.room.member", uid}} {
		if e, _ := getStateEvent(s.db, room, k[0], k[1]); e != nil {
			out = append(out, e.EventID)
		}
	}
	return out
}

func TestRedactionBeforeItsTarget(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	base := bob.send(t, room, "base")
	waitFor(t, "message", func() bool { return hasEvent(alice.s, base) })
	pauseTo(bob.s, alice.s.cfg.ServerName)
	m := bob.send(t, room, "late secret")
	bob.forge(t, alice.s, base, func(p map[string]any) {
		p["type"], p["redacts"], p["content"] = "m.room.redaction", m, map[string]any{}
	})
	resumeTo(bob.s, alice.s.cfg.ServerName)
	waitFor(t, "target", func() bool { return hasEvent(alice.s, m) })
	if e, _ := getEvent(alice.s.db, m); strings.Contains(string(e.Content), "secret") {
		t.Error("a redaction that came first wasn't applied to its target")
	}

	// the copy waiting to be pushed is redacted as well
	sp, _ := loadPDU(bob.s.db, m)
	alice.s.db.Exec("DELETE FROM events WHERE event_id = ?", m)
	alice.s.write(func(tx *sql.Tx) error {
		ev, pdu, err := parsePDU("10", []byte(sp.pdu))
		if err != nil {
			t.Fatal(err)
		}
		if err := alice.s.insertPDU(tx, ev, pdu, evVisible, 0); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(alice.s.pendingEvents[0].Content), "secret") {
			t.Error("the event queued for push still has its content")
		}
		return errBuildOnly
	})
}

func TestRedactedStateLeavesPrevContent(t *testing.T) {
	s := newTestServer(t)
	h := s.routes()
	_, tok := addUser(t, s, "a")
	_, r := do(t, h, "POST", csV3+"/createRoom", tok, map[string]any{})
	room := r["room_id"].(string)
	var ids []string
	for _, topic := range []string{"secret", "two"} {
		_, r = do(t, h, "PUT", csV3+"/rooms/"+room+"/state/m.room.topic/", tok, map[string]any{"topic": topic})
		ids = append(ids, r["event_id"].(string))
	}
	do(t, h, "PUT", csV3+"/rooms/"+room+"/redact/"+ids[0]+"/x", tok, map[string]any{})
	_, e := do(t, h, "GET", csV3+"/rooms/"+room+"/event/"+ids[1], tok, nil)
	if strings.Contains(mustJSON(e), "secret") || !strings.Contains(mustJSON(e), "two") {
		t.Errorf("next state event: %v", e)
	}
}

func TestStateAfterRemoteJoin(t *testing.T) {
	alice, bob := fedAliceBob(t)
	_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat", "name": "N"})
	room := r["room_id"].(string)
	if code, r := bob.do(t, "POST", csV3+"/join/"+room, nil); code != 200 {
		t.Fatal(code, r)
	}
	check := func(when string) {
		t.Helper()
		if code, r := bob.do(t, "GET", csV3+"/rooms/"+room+"/state/m.room.name/", nil); code != 200 || r["name"] != "N" {
			t.Errorf("%s: name %d %v", when, code, r)
		}
		_, r := bob.do(t, "GET", csV3+"/rooms/"+room+"/members", nil)
		if ch, _ := r["chunk"].([]any); len(ch) != 2 {
			t.Errorf("%s: %d members, want 2", when, len(ch))
		}
	}
	check("joined")
	if e, _ := getStateEvent(bob.s.db, room, "m.room.name", ""); e != nil {
		if code, _ := bob.event(t, room, e.EventID); code != 200 {
			t.Errorf("current state event by ID: %d", code)
		}
	}
	bob.do(t, "POST", csV3+"/rooms/"+room+"/leave", nil)
	waitFor(t, "leave", func() bool { m, _ := getMembership(alice.s.db, room, bob.id); return m == "leave" })
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.name/", map[string]any{"name": "later"})
	check("left")
}

func TestBackfillPastState(t *testing.T) {
	alice, bob := fedAliceBob(t)
	_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat"})
	room := r["room_id"].(string)
	want := map[string]bool{}
	for i := 0; i < 5; i++ {
		want[alice.send(t, room, "old")] = true
	}
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.topic/", map[string]any{"topic": "x"})
	for i := 0; i < 2; i++ {
		want[alice.send(t, room, "new")] = true
	}
	if code, r := bob.do(t, "POST", csV3+"/join/"+room, nil); code != 200 {
		t.Fatal(code, r)
	}
	_, sync := bob.do(t, "GET", csV3+"/sync", nil)
	got, create, from := map[string]bool{}, false, ""
	for page := 0; ; page++ {
		if page > 20 {
			t.Fatal("paging never ends")
		}
		_, r := bob.do(t, "GET", csV3+"/rooms/"+room+"/messages?dir=b&limit=3&from="+from, nil)
		for _, e := range r["chunk"].([]any) {
			ev := e.(map[string]any)
			id := ev["event_id"].(string)
			if got[id] {
				t.Errorf("%s twice", id)
			}
			got[id] = true
			create = create || ev["type"] == "m.room.create"
		}
		if from, _ = r["end"].(string); from == "" {
			break
		}
	}
	for id := range want {
		if !got[id] {
			t.Errorf("message %s missing from the history", id)
		}
	}
	if !create {
		t.Error("history doesn't reach the start of the room")
	}
	assertSameState(t, alice.s, bob.s, room)
	_, sync = bob.do(t, "GET", csV3+"/sync?since="+sync["next_batch"].(string), nil)
	if j := sync["rooms"].(map[string]any)["join"].(map[string]any); len(j) != 0 {
		t.Errorf("backfilled history is news to /sync: %v", j)
	}
	// the state is all there in a fresh sync too
	_, sync = bob.do(t, "GET", csV3+"/sync", nil)
	if s := mustJSON(sync); !strings.Contains(s, "m.room.create") || !strings.Contains(s, "m.room.topic") {
		t.Error("state missing from a full sync after backfill")
	}
}

func TestRestrictedJoinIsChecked(t *testing.T) {
	alice, bob := fedAliceBob(t)
	allowed := sharedRoom(t, alice, bob, "private_chat")
	_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat"})
	room := r["room_id"].(string)
	A := alice.s.cfg.ServerName
	var tmpl struct {
		Event map[string]any `json:"event"`
	}
	mj := "/_matrix/federation/v1/make_join/" + pathEscape(room) + "/" + pathEscape(bob.id) + "?ver=10"
	if err := bob.s.fedRequest(context.Background(), "GET", A, mj, nil, &tmpl); err != nil {
		t.Fatal(err)
	}
	_, rules := alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.join_rules/", map[string]any{"join_rule": "restricted",
		"allow": []any{map[string]any{"type": "m.room_membership", "room_id": allowed}}})
	join := func() error {
		pdu, err := bob.s.fillTemplate(tmpl.Event, room, bob.id, "join")
		if err != nil {
			t.Fatal(err)
		}
		jr, _ := getStateEvent(alice.s.db, room, "m.room.join_rules", "")
		pdu["auth_events"] = append(authIDsOf(alice.s, room, alice.id), jr.EventID)
		pdu["prev_events"] = []any{rules["event_id"]}
		pdu["content"] = map[string]any{"membership": "join", "join_authorised_via_users_server": alice.id}
		rr, _ := rulesFor("10")
		id, err := hashAndSign(rr, pdu, bob.s.cfg.ServerName, bob.s.fedKey)
		if err != nil {
			t.Fatal(err)
		}
		return bob.s.fedRequest(context.Background(), "PUT", A, "/_matrix/federation/v2/send_join/"+pathEscape(room)+"/"+pathEscape(id), pdu, nil)
	}
	bob.do(t, "POST", csV3+"/rooms/"+allowed+"/leave", nil)
	waitFor(t, "leave", func() bool { m, _ := getMembership(alice.s.db, allowed, bob.id); return m == "leave" })
	if err := join(); err == nil {
		t.Error("joined a restricted room without being in an allowed one")
	}
	if m, _ := getMembership(alice.s.db, room, bob.id); m == "join" {
		t.Error("bob is in")
	}
	// back in the allowed room the same join is fine
	alice.do(t, "POST", csV3+"/rooms/"+allowed+"/invite", map[string]any{"user_id": bob.id})
	bob.do(t, "POST", csV3+"/join/"+allowed, nil)
	if err := join(); err != nil {
		t.Errorf("a qualifying join was refused: %v", err)
	}
	if m, _ := getMembership(alice.s.db, room, bob.id); m != "join" {
		t.Errorf("bob is %q", m)
	}
}

func TestHugeDepth(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	m := bob.send(t, room, "x")
	waitFor(t, "message", func() bool { return hasEvent(alice.s, m) })
	id := bob.forge(t, alice.s, m, func(p map[string]any) { p["depth"] = json.Number(fmt.Sprint(int64(maxSafeInt))) })
	if !hasEvent(alice.s, id) {
		t.Fatal("event at the greatest depth refused")
	}
	alice.send(t, room, "still works")
}

func TestHiddenEventsAreHidden(t *testing.T) {
	s := newTestServer(t)
	h := s.routes()
	_, tok := addUser(t, s, "a")
	_, r := do(t, h, "POST", csV3+"/createRoom", tok, map[string]any{})
	room := r["room_id"].(string)
	m := send(t, h, tok, room, "t1", "x")
	for hidden, want := range map[int]int{evVisible: 200, evOutlier: 404, evSoftFailed: 404, evRejected: 404} {
		s.db.Exec("UPDATE events SET hidden = ? WHERE event_id = ?", hidden, m)
		for _, what := range []string{"event", "context"} {
			if code, _ := do(t, h, "GET", csV3+"/rooms/"+room+"/"+what+"/"+m, tok, nil); code != want {
				t.Errorf("hidden=%d /%s: %d, want %d", hidden, what, code, want)
			}
		}
	}
}

func TestSyncDuringProfileChange(t *testing.T) {
	const newName = "new name" // the space keeps it from turning up in a random ID
	s := newTestServer(t)
	h := s.routes()
	_, at := addUser(t, s, "a")
	bid, bt := addUser(t, s, "b")
	_, r := do(t, h, "POST", csV3+"/createRoom", at, map[string]any{"preset": "public_chat"})
	room := r["room_id"].(string)
	do(t, h, "POST", csV3+"/join/"+room, bt, nil)
	since := s.committed.Load()
	m := send(t, h, at, room, "t1", "hi")
	cur := s.committed.Load()
	// lands after /sync read its position, before it built the answer
	do(t, h, "PUT", csV3+"/profile/"+bid+"/displayname", bt, map[string]any{"displayname": newName})
	sess := &Session{UserID: bid, DeviceID: deviceOf(s, bid)}
	first, _, err := s.buildSync(sess, since, cur, false, 20)
	if err != nil || !strings.Contains(mustJSON(first), m) {
		t.Errorf("message lost from /sync (%v)", err)
	}
	if strings.Contains(mustJSON(first), newName) {
		t.Error("/sync went past its position")
	}
	second, _, _ := s.buildSync(sess, cur, s.committed.Load(), false, 20)
	if j := mustJSON(second); strings.Contains(j, m) || !strings.Contains(j, newName) {
		t.Errorf("second sync: %s", j)
	}
}

func TestDatabaseErrorIsNotALogout(t *testing.T) {
	s := newTestServer(t)
	h := s.routes()
	_, tok := addUser(t, s, "a")
	if code, r := do(t, h, "GET", csV3+"/account/whoami", "nonsense", nil); code != 401 || r["errcode"] != "M_UNKNOWN_TOKEN" {
		t.Errorf("bad token: %d %v", code, r)
	}
	s.db.Close()
	if code, r := do(t, h, "GET", csV3+"/account/whoami", tok, nil); code != 500 || r["errcode"] == "M_UNKNOWN_TOKEN" {
		t.Errorf("database error: %d %v", code, r)
	}
}

func TestLoginLimitUnderConcurrency(t *testing.T) {
	s := newTestServer(t)
	h := s.routes()
	addUser(t, s, "a")
	login := func(pw string) int {
		code, _ := do(t, h, "POST", csV3+"/login", "", map[string]any{"type": "m.login.password",
			"identifier": map[string]any{"type": "m.id.user", "user": "a"}, "password": pw})
		return code
	}
	var checked, limited atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 14; i++ { // good logins don't count, even all at once
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code := login("password123"); code != 200 {
				t.Errorf("good login: %d", code)
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch login("wrong") {
			case 403:
				checked.Add(1)
			case 429:
				limited.Add(1)
			}
		}()
	}
	wg.Wait()
	if checked.Load() != 10 || limited.Load() != 30 {
		t.Errorf("%d guesses checked, %d refused; want 10 and 30", checked.Load(), limited.Load())
	}
}

func TestReuploadKeepsCrossSigning(t *testing.T) {
	s := newTestServer(t)
	h := s.routes()
	uid, tok := addUser(t, s, "a")
	dev := deviceOf(s, uid)
	up := func(key, sig string) string {
		do(t, h, "POST", csV3+"/keys/upload", tok, map[string]any{"device_keys": map[string]any{"user_id": uid, "device_id": dev,
			"algorithms": []any{"x"}, "keys": map[string]any{"ed25519:" + dev: key},
			"signatures": map[string]any{uid: map[string]any{"ed25519:" + dev: sig}}}})
		var k string
		s.db.QueryRow("SELECT keys FROM device_keys WHERE user_id = ?", uid).Scan(&k)
		return k
	}
	signed, _ := mergeSignatures(up("K", "S1"), uid, map[string]any{"ed25519:MASTER": "CROSS"})
	s.db.Exec("UPDATE device_keys SET keys = ? WHERE user_id = ?", signed, uid)
	if k := up("K", "S2"); !strings.Contains(k, "CROSS") || !strings.Contains(k, "S2") || strings.Contains(k, "S1") {
		t.Errorf("same keys again: %s", k)
	}
	if k := up("OTHER", "S3"); strings.Contains(k, "CROSS") {
		t.Errorf("new keys kept the old signature: %s", k)
	}
}

func TestShutdownFederatedRoom(t *testing.T) {
	alice, bob := fedAliceBob(t)
	room := sharedRoom(t, alice, bob, "public_chat")
	mustAdmin(t, bob.s, "cli", "rooms shutdown "+room)
	if m, _ := getMembership(bob.s.db, room, alice.id); m != "join" {
		t.Errorf("made up a leave for alice: %q", m)
	}
	waitFor(t, "bob's leave on A", func() bool { m, _ := getMembership(alice.s.db, room, bob.id); return m == "leave" })
	if code, r := bob.do(t, "POST", csV3+"/join/"+room+"?server_name="+alice.s.cfg.ServerName, nil); code != 403 {
		t.Errorf("bob rejoined the shut down room: %d %v", code, r)
	}
	if code, _ := alice.do(t, "POST", csV3+"/rooms/"+room+"/invite", map[string]any{"user_id": bob.id}); code != 403 {
		t.Errorf("invite to the shut down room: %d", code)
	}
}

func TestDeactivateWithRemoteInvite(t *testing.T) {
	alice, bob := fedAliceBob(t)
	_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"invite": []string{bob.id}})
	room := r["room_id"].(string)
	mustAdmin(t, bob.s, "cli", "users deactivate bob")
	if code, _ := bob.do(t, "GET", csV3+"/account/whoami", nil); code != 401 {
		t.Errorf("still logged in: %d", code)
	}
	waitFor(t, "declined invite on A", func() bool { m, _ := getMembership(alice.s.db, room, bob.id); return m == "leave" })
	if out, err := bob.s.runAdmin("cli", []string{"users", "reset-password", "bob"}); err == nil {
		t.Errorf("new password for a deactivated account: %q", out)
	}
}

// The last user of a server is kicked right after other changes: the server
// needs those too, but nothing from before they joined or after the kick.
func TestKickAfterChanges(t *testing.T) {
	alice, bob := fedAliceBob(t)
	B := bob.s.cfg.ServerName
	kick := func(room string) {
		t.Helper()
		if code, r := alice.do(t, "POST", csV3+"/rooms/"+room+"/kick", map[string]any{"user_id": bob.id}); code != 200 {
			t.Fatal(code, r)
		}
	}
	room := sharedRoom(t, alice, bob, "public_chat")
	warm := alice.send(t, room, "warm up")
	waitFor(t, "first message", func() bool { return hasEvent(bob.s, warm) })
	pauseTo(alice.s, B)
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.topic/", map[string]any{"topic": "t"})
	var last string
	for i := 0; i < fedTxnPDUs+5; i++ { // more than one transaction
		last = alice.send(t, room, "before the kick")
	}
	kick(room)
	secret := alice.send(t, room, "after the kick")
	_, pdus, err := alice.s.pendingFor(B, 0)
	if err != nil || strings.Contains(mustJSON(pdus), "after the kick") {
		t.Errorf("would send what bob's server may not see (%v)", err)
	}
	resumeTo(alice.s, B)
	waitFor(t, "kick on B", func() bool { m, _ := getMembership(bob.s.db, room, bob.id); return m == "leave" })
	if !hasEvent(bob.s, last) || topicOf(bob.s, room) != "t" {
		t.Error("changes before the kick are missing")
	}
	time.Sleep(200 * time.Millisecond)
	if _, _, ok := haveEvent(bob.s.db, secret); ok {
		t.Error("message from after the kick was sent")
	}

	// nor anything from before they joined, however far behind the sender is
	_, r := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat"})
	room2 := r["room_id"].(string)
	pauseTo(alice.s, B)
	alice.send(t, room2, "before the join")
	if code, r := bob.do(t, "POST", csV3+"/join/"+room2, nil); code != 200 {
		t.Fatal(code, r)
	}
	alice.send(t, room2, "while joined")
	kick(room2)
	var from int64
	alice.s.db.QueryRow("SELECT last_stream FROM fed_destinations WHERE server = ?", B).Scan(&from)
	_, pdus, _ = alice.s.pendingFor(B, from)
	if j := mustJSON(pdus); strings.Contains(j, "before the join") || !strings.Contains(j, "while joined") {
		t.Errorf("pending: %s", j)
	}
}

// A server joins for the first time and is out again before the sender ran.
func TestKickBeforeFirstSend(t *testing.T) {
	alice, bob := fedAliceBob(t)
	alice.s.fedOut.mu.Lock() // hold the sender back
	id := sharedRoom(t, alice, bob, "public_chat")
	alice.do(t, "POST", csV3+"/rooms/"+id+"/kick", map[string]any{"user_id": bob.id})
	alice.s.fedOut.mu.Unlock()
	waitFor(t, "kick on B", func() bool { m, _ := getMembership(bob.s.db, id, bob.id); return m == "leave" })
}

// hangingRT never answers for one server.
type hangingRT struct {
	http.RoundTripper
	host string
	hung chan struct{}
}

func (h hangingRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Host == h.host {
		select {
		case h.hung <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	return h.RoundTripper.RoundTrip(r)
}

func TestHangingServerDelaysNobody(t *testing.T) {
	ss, hs := fedServers(t, 3)
	var u []fedUser
	for i, name := range []string{"alice", "bob", "carol"} {
		id, tok := addUser(t, ss[i], name)
		u = append(u, fedUser{ss[i], hs[i], id, tok})
	}
	_, r := u[0].do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat"})
	room := r["room_id"].(string)
	for _, x := range u[1:] {
		if code, r := x.do(t, "POST", csV3+"/join/"+room, nil); code != 200 {
			t.Fatal(code, r)
		}
	}
	m := u[0].send(t, room, "warm up")
	waitFor(t, "first message", func() bool { return hasEvent(ss[1], m) && hasEvent(ss[2], m) })
	hung := make(chan struct{}, 1)
	// a client of its own, as the sender may be reading the old one
	alice2 := *ss[0].fedClient
	alice2.Transport = hangingRT{alice2.Transport, ss[2].cfg.ServerName, hung}
	pauseTo(ss[0], ss[1].cfg.ServerName)
	pauseTo(ss[0], ss[2].cfg.ServerName)
	time.Sleep(50 * time.Millisecond)
	ss[0].fedClient.Transport = alice2.Transport
	resumeTo(ss[0], ss[1].cfg.ServerName)
	resumeTo(ss[0], ss[2].cfg.ServerName)
	u[0].send(t, room, "hangs for C")
	<-hung
	for i := 0; i < 3; i++ {
		start := time.Now()
		m := u[0].send(t, room, "for B")
		waitFor(t, "message on B", func() bool { return hasEvent(ss[1], m) })
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("B waited %v because C hangs", d)
		}
	}
}

func TestPushRetryFreesItsSlot(t *testing.T) {
	s := newTestServer(t)
	s.pushClient = http.DefaultClient
	s.pushSem = make(chan struct{}, 1)
	var calls atomic.Int64
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(502)
		}
	}))
	defer bad.Close()
	s.pushSem <- struct{}{}
	done := make(chan struct{})
	go func() { s.deliver(bad.URL, []byte("{}"), "u", "a"); close(done) }()
	select { // the retry comes after 2s; the slot must be free long before
	case s.pushSem <- struct{}{}:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("slot held while waiting to retry")
	}
	<-s.pushSem
	<-done
	if calls.Load() != 2 || len(s.pushSem) != 0 {
		t.Errorf("%d calls, %d slots still taken", calls.Load(), len(s.pushSem))
	}
}

// A former member sees the room up to when they left, also if they were
// banned afterwards, and no newer replies in thread summaries.
func TestFormerMemberView(t *testing.T) {
	s := newTestServer(t)
	h := s.routes()
	_, at := addUser(t, s, "a")
	bid, bt := addUser(t, s, "b")
	_, r := do(t, h, "POST", csV3+"/createRoom", at, map[string]any{"preset": "public_chat", "topic": "old"})
	room := csV3 + "/rooms/" + r["room_id"].(string)
	do(t, h, "POST", room+"/join", bt, nil)
	root := send(t, h, at, r["room_id"].(string), "t1", "root")
	do(t, h, "POST", room+"/leave", bt, nil)
	do(t, h, "PUT", room+"/send/m.room.message/t2", at, map[string]any{"msgtype": "m.text", "body": "SECRET",
		"m.relates_to": map[string]any{"rel_type": "m.thread", "event_id": root}})
	do(t, h, "PUT", room+"/state/m.room.topic/", at, map[string]any{"topic": "SECRET"})
	check := func(when string) {
		t.Helper()
		for _, p := range []string{"/messages?dir=b&limit=50", "/event/" + root, "/context/" + root, "/state/m.room.topic/", "/members", "/threads"} {
			if p == "/threads" {
				p = strings.Replace(room, "/v3/", "/v1/", 1) + p
			} else {
				p = room + p
			}
			code, r := do(t, h, "GET", p, bt, nil)
			if code != 200 || strings.Contains(mustJSON(r), "SECRET") {
				t.Errorf("%s: %s: %d %v", when, p, code, r)
			}
		}
	}
	check("left")
	if code, r := do(t, h, "POST", room+"/ban", at, map[string]any{"user_id": bid}); code != 200 {
		t.Fatal(code, r)
	}
	check("banned")
	if _, r := do(t, h, "GET", room+"/event/"+root, at, nil); !strings.Contains(mustJSON(r), "SECRET") {
		t.Error("members should see the thread's latest reply")
	}
}
