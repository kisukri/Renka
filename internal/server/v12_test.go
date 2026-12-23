package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Room version 12: the room ID is the create event's hash, creators have
// unlimited power, state resolution v2.1 (see also the Synapse vectors).

func createV12(t *testing.T, u fedUser, body map[string]any) (int, map[string]any) {
	t.Helper()
	body["room_version"] = "12"
	return u.do(t, "POST", csV3+"/createRoom", body)
}

func TestCreateV12Room(t *testing.T) {
	s := fedTestServer(t, t.TempDir(), true)
	defer s.db.Close()
	h := s.routes()
	id, tok := addUser(t, s, "alice")
	bid, _ := addUser(t, s, "bob")
	alice := fedUser{s, h, id, tok}

	seen := map[string]bool{}
	for _, federate := range []bool{true, true, true, false, false} {
		code, res := createV12(t, alice, map[string]any{"preset": "trusted_private_chat", "invite": []string{bid},
			"creation_content": map[string]any{"m.federate": federate}, "name": "n"})
		if code != 200 {
			t.Fatal(code, res)
		}
		room := res["room_id"].(string)
		if !isHashRoomID(room) || seen[room] {
			t.Fatalf("room ID %s", room)
		}
		seen[room] = true
		create, _ := getStateEvent(s.db, room, "m.room.create", "")
		if create.EventID != createIDOf(room) {
			t.Errorf("room %s made by %s", room, create.EventID)
		}
		if c := contentOf(create); mustJSON(c["additional_creators"]) != `["`+bid+`"]` || c["creator"] != nil {
			t.Errorf("create event: %s", create.Content)
		}
		pl, _ := getStateEvent(s.db, room, "m.room.power_levels", "")
		c := contentOf(pl)
		if len(c["users"].(map[string]any)) != 0 || asLevel(c["events"].(map[string]any)["m.room.tombstone"]) != 150 {
			t.Errorf("power levels: %s", pl.Content)
		}
		if federate {
			checkRoomGraph(t, s, room)
		}
		// both creators outrank any level
		p, _ := loadPowerLevels(s.db, room, create)
		if p.userLevel(id) != creatorLevel || p.userLevel(bid) != creatorLevel || p.userLevel("@x:y") != 0 {
			t.Error("wrong levels")
		}
		if code, res := alice.do(t, "POST", csV3+"/rooms/"+room+"/kick", map[string]any{"user_id": bid}); code != 403 {
			t.Errorf("a creator threw out another: %d %v", code, res)
		}
	}
	for _, bad := range []map[string]any{
		{"creation_content": map[string]any{"additional_creators": "@b:x"}},
		{"creation_content": map[string]any{"additional_creators": []any{"bob"}}},
		{"power_level_content_override": map[string]any{"users": map[string]any{id: 100}}},
		{"preset": "trusted_private_chat", "invite": []string{bid}, "power_level_content_override": map[string]any{"users": map[string]any{bid: 50}}},
	} {
		if code, res := createV12(t, alice, bad); code != 400 {
			t.Errorf("%v: %d %v", bad, code, res)
		}
	}
	if code, res := createV12(t, alice, map[string]any{"power_level_content_override": map[string]any{"users": map[string]any{bid: 50}}}); code != 200 {
		t.Errorf("a level for someone else: %d %v", code, res)
	}
}

func TestV12AcrossServers(t *testing.T) {
	alice, bob := fedAliceBob(t)
	code, res := createV12(t, alice, map[string]any{"preset": "trusted_private_chat", "invite": []string{bob.id}})
	if code != 200 {
		t.Fatal(code, res)
	}
	room := res["room_id"].(string)
	_, sy := bob.do(t, "GET", csV3+"/sync", nil)
	if !strings.Contains(mustJSON(sy["rooms"]), `"type":"m.room.create"`) || strings.Contains(mustJSON(sy["rooms"]), "signatures") {
		t.Errorf("invite as bob's client sees it: %s", mustJSON(sy["rooms"]))
	}
	if code, res := bob.do(t, "POST", csV3+"/join/"+room, map[string]any{}); code != 200 {
		t.Fatalf("join: %d %v", code, res)
	}
	cid, ct := addUser(t, alice.s, "carol")
	carol := fedUser{alice.s, alice.h, cid, ct}
	alice.do(t, "POST", csV3+"/rooms/"+room+"/invite", map[string]any{"user_id": cid})
	carol.do(t, "POST", csV3+"/join/"+room, map[string]any{})

	// bob, a creator from another server, has all power without a level
	if code, res := bob.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.power_levels/", map[string]any{"users": map[string]any{cid: 100}, "ban": 99}); code != 200 {
		t.Fatalf("bob's power levels: %d %v", code, res)
	}
	waitFor(t, "power levels at alice's", func() bool {
		pl, _ := getStateEvent(alice.s.db, room, "m.room.power_levels", "")
		return asLevel(contentOf(pl)["ban"]) == 99
	})
	if code, _ := carol.do(t, "POST", csV3+"/rooms/"+room+"/kick", map[string]any{"user_id": bob.id}); code != 403 {
		t.Errorf("carol (100) kicked a creator: %d", code)
	}
	m := carol.send(t, room, "bad words")
	waitFor(t, "carol's message", func() bool { return hasEvent(bob.s, m) })
	bob.do(t, "PUT", csV3+"/rooms/"+room+"/redact/"+m+"/r", map[string]any{})
	waitFor(t, "bob's redaction at alice's", func() bool { e, _ := getEvent(alice.s.db, m); return string(e.Content) == "{}" })

	// a fork: both change the topic, and bob takes carol's power while she names the room
	pauseTo(alice.s, bob.s.cfg.ServerName)
	pauseTo(bob.s, alice.s.cfg.ServerName)
	carol.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.name/", map[string]any{"name": "carol's"})
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.topic/", map[string]any{"topic": "a"})
	bob.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.power_levels/", map[string]any{"users": map[string]any{}})
	bob.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.topic/", map[string]any{"topic": "b"})
	resumeTo(alice.s, bob.s.cfg.ServerName)
	resumeTo(bob.s, alice.s.cfg.ServerName)
	x, y := alice.send(t, room, "x"), bob.send(t, room, "y")
	waitFor(t, "both sides", func() bool { return hasEvent(alice.s, y) && hasEvent(bob.s, x) })
	assertSameState(t, alice.s, bob.s, room)
	if stateString(alice.s.db, room, "m.room.name", "", "name") != "" {
		t.Error("carol's name survived her demotion")
	}
	checkGraph(t, alice.s, room)
	checkGraph(t, bob.s, room)

	// history and coming back: the room ID doesn't say which server to ask
	if code, res := bob.do(t, "POST", csV3+"/rooms/"+room+"/leave", map[string]any{}); code != 200 {
		t.Fatal(code, res)
	}
	waitFor(t, "bob gone", func() bool { m, _ := getMembership(alice.s.db, room, bob.id); return m == "leave" })
	alice.do(t, "POST", csV3+"/rooms/"+room+"/invite", map[string]any{"user_id": bob.id})
	if code, res := bob.do(t, "POST", csV3+"/join/"+room, map[string]any{}); code != 200 {
		t.Fatalf("bob coming back: %d %v", code, res)
	}
	waitFor(t, "bob back", func() bool { m, _ := getMembership(alice.s.db, room, bob.id); return m == "join" })
	// everyone on the creator's server leaves and comes back
	alice.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.join_rules/", map[string]any{"join_rule": "public"})
	waitFor(t, "join rules", func() bool {
		return stateString(bob.s.db, room, "m.room.join_rules", "", "join_rule") == "public"
	})
	carol.do(t, "POST", csV3+"/rooms/"+room+"/leave", map[string]any{})
	alice.do(t, "POST", csV3+"/rooms/"+room+"/leave", map[string]any{})
	waitFor(t, "alice gone", func() bool { m, _ := getMembership(bob.s.db, room, alice.id); return m == "leave" })
	bob.do(t, "PUT", csV3+"/rooms/"+room+"/state/m.room.topic/", map[string]any{"topic": "while away"})
	if code, res := alice.do(t, "POST", csV3+"/join/"+room, map[string]any{}); code != 200 {
		t.Fatalf("alice coming back: %d %v", code, res)
	}
	if topicOf(alice.s, room) != "while away" {
		t.Errorf("alice came back to an old state: %q", topicOf(alice.s, room))
	}
}

// A v12 room nobody else is in belongs to us, like a room ID with our name.
func TestV12RejoinOwnRoom(t *testing.T) {
	alice, _ := fedAliceBob(t)
	_, res := createV12(t, alice, map[string]any{"preset": "public_chat"})
	room := res["room_id"].(string)
	alice.do(t, "POST", csV3+"/rooms/"+room+"/leave", map[string]any{})
	if code, res := alice.do(t, "POST", csV3+"/join/"+room, map[string]any{}); code != 200 {
		t.Errorf("rejoining: %d %v", code, res)
	}
}

func TestV12Forgeries(t *testing.T) {
	alice, bob := fedAliceBob(t)
	_, res := createV12(t, alice, map[string]any{"preset": "public_chat",
		"power_level_content_override": map[string]any{"users": map[string]any{bob.id: 100}}})
	room := res["room_id"].(string)
	if code, res := bob.do(t, "POST", csV3+"/join/"+room+"?via="+alice.s.cfg.ServerName, map[string]any{}); code != 200 {
		t.Fatal(code, res)
	}
	base := bob.send(t, room, "base")
	waitFor(t, "base", func() bool { return hasEvent(alice.s, base) })
	power := func(users map[string]any) func(map[string]any) {
		return func(p map[string]any) {
			// the rest stays: bob (100) can't touch the tombstone's 150
			pl, _ := getStateEvent(alice.s.db, room, "m.room.power_levels", "")
			c := contentOf(pl)
			c["users"], c["ban"] = users, 60
			p["type"], p["state_key"], p["content"] = "m.room.power_levels", "", c
		}
	}
	if id := bob.forge(t, alice.s, base, power(map[string]any{bob.id: 100})); !hasEvent(alice.s, id) {
		t.Error("a proper event from outside the server wasn't taken")
	}
	if id := bob.forge(t, alice.s, base, power(map[string]any{bob.id: 100, alice.id: 0})); hasEvent(alice.s, id) {
		t.Error("power levels that name the creator were taken")
	}
	if id := bob.forge(t, alice.s, base, func(p map[string]any) {
		p["auth_events"] = append(p["auth_events"].([]any), createIDOf(room))
	}); hasEvent(alice.s, id) {
		t.Error("an event that lists the create event was taken")
	}
	if id := bob.forge(t, alice.s, base, func(p map[string]any) {
		p["type"], p["state_key"], p["content"] = "m.room.member", alice.id, map[string]any{"membership": "leave"}
	}); hasEvent(alice.s, id) {
		t.Error("the creator was kicked")
	}

	create, _ := loadPDU(alice.s.db, createIDOf(room))
	if ev, _, err := parsePDU("12", []byte(create.pdu)); err != nil || ev.RoomID != room {
		t.Fatalf("own create event: %v", err)
	}
	if _, _, err := parsePDU("11", []byte(create.pdu)); err == nil {
		t.Error("a create event without a room_id is only for v12")
	}
	var p map[string]any
	json.Unmarshal([]byte(create.pdu), &p)
	p["room_id"] = room
	if _, _, err := parsePDU("12", []byte(mustJSON(p))); err == nil {
		t.Error("a create event with a room_id was taken")
	}
	msg, _ := loadPDU(alice.s.db, base)
	if ev, _, err := parsePDU("12", []byte(msg.pdu)); err != nil || ev.AuthEvents[len(ev.AuthEvents)-1] != createIDOf(room) {
		t.Errorf("message: %v", err)
	}
	for _, v := range []string{"10", "11"} {
		if _, _, err := parsePDU(v, []byte(msg.pdu)); err == nil {
			t.Errorf("a v12 room ID was taken in v%s", v)
		}
	}
	for _, bad := range []string{"!r:x", room[:43], room + "A", "!" + strings.Repeat("+", 43)} {
		if _, _, err := parsePDU("12", []byte(strings.Replace(msg.pdu, room, bad, 1))); err == nil {
			t.Errorf("room ID %s was taken in v12", bad)
		}
	}
}

// New rooms are v12 unless the config says otherwise.
func TestDefaultRoomVersion(t *testing.T) {
	for line, want := range map[string]string{"": "12", "default_room_version = 10\n": "10", "default_room_version = 11\n": "11"} {
		dir := t.TempDir()
		conf := filepath.Join(dir, "renka.conf")
		os.WriteFile(conf, []byte("server_name = v.test\ndatabase = "+dir+"/t.db\nmedia_dir = "+dir+"/m\n"+line), 0o600)
		cfg, err := loadConfig(conf)
		if err != nil {
			t.Fatal(err)
		}
		s, err := newServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer s.db.Close()
		h := s.routes()
		_, tok := addUser(t, s, "alice")
		_, caps := do(t, h, "GET", csV3+"/capabilities", tok, nil)
		if d := caps["capabilities"].(map[string]any)["m.room_versions"].(map[string]any)["default"]; d != want {
			t.Errorf("%q: apps are told the default is %v", line, d)
		}
		code, res := do(t, h, "POST", csV3+"/createRoom", tok, map[string]any{})
		if code != 200 {
			t.Fatal(code, res)
		}
		if v := roomVersion(s.db, res["room_id"].(string)); v != want {
			t.Errorf("%q: new room is version %s, want %s", line, v, want)
		}
		if err := s.ensureAdminRoom(); err != nil {
			t.Errorf("%q: admin room: %v", line, err)
		}
	}
}
