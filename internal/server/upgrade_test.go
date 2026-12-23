package server

import (
	"strings"
	"testing"
)

func upgrade(t *testing.T, u fedUser, room, version string, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"new_version": version}
	for k, v := range extra {
		body[k] = v
	}
	code, res := u.do(t, "POST", csV3+"/rooms/"+room+"/upgrade", body)
	if code != 200 {
		t.Fatalf("upgrade to %s: %d %v", version, code, res)
	}
	return res["replacement_room"].(string)
}

func TestUpgradeRoom(t *testing.T) {
	for _, vers := range [][2]string{{"10", "12"}, {"11", "10"}, {"12", "11"}, {"12", "12"}} {
		for _, federation := range []bool{true, false} {
			testUpgrade(t, vers[0], vers[1], federation)
		}
	}
}

func testUpgrade(t *testing.T, from, to string, federation bool) {
	s := fedTestServer(t, t.TempDir(), federation)
	defer s.db.Close()
	h := s.routes()
	user := func(n string) fedUser { id, tok := addUser(t, s, n); return fedUser{s, h, id, tok} }
	alice, bob, carol, mallory := user("alice"), user("bob"), user("carol"), user("mallory")
	ok := func(u fedUser, method, path string, body any) map[string]any {
		t.Helper()
		code, res := u.do(t, method, csV3+path, body)
		if code != 200 {
			t.Fatalf("%s->%s: %s %s: %d %v", from, to, method, path, code, res)
		}
		return res
	}
	old := ok(alice, "POST", "/createRoom", map[string]any{"room_version": from, "preset": "public_chat", "visibility": "public",
		"name": "the room", "topic": "talk", "room_alias_name": "main", "creation_content": map[string]any{"type": "m.space"},
		"initial_state": []any{
			map[string]any{"type": "m.room.encryption", "content": map[string]any{"algorithm": "m.megolm.v1.aes-sha2"}},
			map[string]any{"type": "m.space.child", "state_key": "!in:x", "content": map[string]any{"via": []string{"x"}}},
			map[string]any{"type": "m.space.child", "state_key": "!out:x", "content": map[string]any{}}}})["room_id"].(string)
	for _, u := range []fedUser{bob, carol, mallory} {
		ok(u, "POST", "/join/"+old, map[string]any{})
	}
	ok(alice, "POST", "/rooms/"+old+"/ban", map[string]any{"user_id": mallory.id, "reason": "rude"})
	pl := contentOf(func() *Event { e, _ := getStateEvent(s.db, old, "m.room.power_levels", ""); return e }())
	pl["users"].(map[string]any)[bob.id] = 50
	pl["kick"] = 42
	ok(alice, "PUT", "/rooms/"+old+"/state/m.room.power_levels/", pl)
	// bob's own settings
	ok(bob, "PUT", "/user/"+bob.id+"/rooms/"+old+"/account_data/m.tag", map[string]any{"tags": map[string]any{"m.favourite": map[string]any{}}})
	ok(bob, "PUT", "/user/"+bob.id+"/account_data/m.direct", map[string]any{alice.id: []string{old}})
	ok(bob, "PUT", "/pushrules/global/override/"+old, map[string]any{"actions": []any{},
		"conditions": []any{map[string]any{"kind": "event_match", "key": "room_id", "pattern": old}}})

	for _, c := range []struct {
		u    fedUser
		body map[string]any
		want int
	}{
		{bob, map[string]any{"new_version": to}, 403}, // 50 isn't enough for a tombstone
		{mallory, map[string]any{"new_version": to}, 403},
		{alice, map[string]any{}, 400},
		{alice, map[string]any{"new_version": "9"}, 400},
		{alice, map[string]any{"new_version": "12", "additional_creators": "x"}, 400},
	} {
		if code, res := c.u.do(t, "POST", csV3+"/rooms/"+old+"/upgrade", c.body); code != c.want {
			t.Errorf("%s with %v: %d %v, want %d", c.u.id, c.body, code, res, c.want)
		}
	}
	if stateString(s.db, old, "m.room.tombstone", "", "body") != "" {
		t.Fatal("a refused upgrade left a tombstone")
	}
	if code, _ := alice.do(t, "POST", csV3+"/rooms/!none:x/upgrade", map[string]any{"new_version": to}); code != 404 {
		t.Errorf("unknown room: %d", code)
	}

	extra := map[string]any{}
	if to == "12" {
		extra["additional_creators"] = []string{bob.id}
	}
	room := upgrade(t, alice, old, to, extra)
	if again := upgrade(t, alice, old, to, extra); again != room {
		t.Errorf("the same request made a second room: %s, %s", room, again)
	}
	if v := roomVersion(s.db, room); v != to || (to == "12") != isHashRoomID(room) {
		t.Errorf("%s has version %s", room, v)
	}
	if federation {
		checkRoomGraph(t, s, room)
		checkRoomGraph(t, s, old)
	}
	tomb, _ := getStateEvent(s.db, old, "m.room.tombstone", "")
	create, _ := getStateEvent(s.db, room, "m.room.create", "")
	cc := contentOf(create)
	pred, _ := cc["predecessor"].(map[string]any)
	if contentOf(tomb)["replacement_room"] != room || pred["room_id"] != old || cc["type"] != "m.space" {
		t.Errorf("tombstone %s, create %s", tomb.Content, create.Content)
	}
	if _, has := pred["event_id"]; has == (to == "12") || has && pred["event_id"] != tomb.EventID {
		t.Errorf("predecessor %v", pred)
	}
	for typ, f := range map[string][2]string{"m.room.name": {"name", "the room"}, "m.room.topic": {"topic", "talk"},
		"m.room.join_rules": {"join_rule", "public"}, "m.room.encryption": {"algorithm", "m.megolm.v1.aes-sha2"},
		"m.room.canonical_alias": {"alias", "#main:fed.test"}, "m.room.history_visibility": {"history_visibility", "shared"}} {
		if got := stateString(s.db, room, typ, "", f[0]); got != f[1] {
			t.Errorf("%s->%s: %s is %q", from, to, typ, got)
		}
	}
	if in, _ := getStateEvent(s.db, room, "m.space.child", "!in:x"); in == nil {
		t.Error("space child lost")
	}
	if out, _ := getStateEvent(s.db, room, "m.space.child", "!out:x"); out != nil {
		t.Error("a removed space child came back")
	}
	if m, _ := getMembership(s.db, room, mallory.id); m != "ban" {
		t.Errorf("mallory is %q in the new room", m)
	}
	// power: alice on top, bob as before (or a creator), the rest copied
	levels, _ := loadPowerLevels(s.db, room, create)
	if a := levels.userLevel(alice.id); a < 100 || levels.kick != 42 || a < levels.eventLevel("m.room.tombstone", true) {
		t.Errorf("%s->%s: alice has %d, kick needs %d", from, to, a, levels.kick)
	}
	if want := map[bool]int64{true: creatorLevel, false: 50}[to == "12"]; levels.userLevel(bob.id) != want {
		t.Errorf("bob has %d, want %d", levels.userLevel(bob.id), want)
	}
	// the old room is quiet, the directory leads to the new one
	if code, _ := carol.do(t, "PUT", csV3+"/rooms/"+old+"/send/m.room.message/x", map[string]any{"body": "still here"}); code != 403 {
		t.Errorf("carol talking in the old room: %d", code)
	}
	if stateString(s.db, old, "m.room.canonical_alias", "", "alias") != "" {
		t.Error("the old room still shows the alias")
	}
	if d := ok(bob, "GET", "/directory/room/%23main:fed.test", nil); d["room_id"] != room {
		t.Errorf("alias leads to %v", d["room_id"])
	}
	if d := mustJSON(ok(bob, "GET", "/publicRooms", nil)); strings.Contains(d, old) || !strings.Contains(d, room) {
		t.Errorf("public rooms: %s", d)
	}

	// bob follows, and finds his settings
	since := ok(bob, "GET", "/sync", nil)["next_batch"].(string)
	ok(bob, "POST", "/join/"+room, map[string]any{})
	ok(bob, "POST", "/join/"+room, map[string]any{})
	sy := mustJSON(ok(bob, "GET", "/sync?since="+since, nil)["rooms"].(map[string]any)["join"].(map[string]any)[room])
	if !strings.Contains(sy, "m.favourite") {
		t.Errorf("tag not in sync: %s", sy)
	}
	if d := mustJSON(ok(bob, "GET", "/user/"+bob.id+"/account_data/m.direct", nil)); strings.Count(d, room) != 1 || strings.Count(d, old) != 1 {
		t.Errorf("direct chats: %s", d)
	}
	rules := loadPushRules(s.db, bob.id).Global["override"]
	i := findRule(rules, room)
	if i < 0 || findRule(rules, old) < 0 || !strings.Contains(mustJSON(rules[i]["conditions"]), room) {
		t.Errorf("push rules: %s", mustJSON(rules))
	}
	if code, _ := mallory.do(t, "POST", csV3+"/join/"+room, map[string]any{}); code != 403 {
		t.Errorf("mallory joined the new room: %d", code)
	}
}

// Claiming to replace a room gives nothing unless that room agrees.
func TestFakePredecessor(t *testing.T) {
	s := fedTestServer(t, t.TempDir(), true)
	defer s.db.Close()
	h := s.routes()
	aid, at := addUser(t, s, "alice")
	mid, mt := addUser(t, s, "mallory")
	alice, mallory := fedUser{s, h, aid, at}, fedUser{s, h, mid, mt}
	_, res := alice.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat", "visibility": "public", "room_alias_name": "real"})
	real := res["room_id"].(string)
	_, res = mallory.do(t, "POST", csV3+"/createRoom", map[string]any{"preset": "public_chat",
		"creation_content": map[string]any{"predecessor": map[string]any{"room_id": real, "event_id": "$x"}}})
	fake := res["room_id"].(string)
	alice.do(t, "POST", csV3+"/join/"+fake, map[string]any{})
	if _, d := alice.do(t, "GET", csV3+"/directory/room/%23real:fed.test", nil); d["room_id"] != real {
		t.Errorf("alias stolen by %v", d["room_id"])
	}
	var pub int
	s.db.QueryRow("SELECT published FROM rooms WHERE room_id = ?", real).Scan(&pub)
	if pub != 1 {
		t.Error("the real room was taken out of the directory")
	}
}

func TestUpgradeAcrossServers(t *testing.T) {
	alice, bob := fedAliceBob(t)
	old := sharedRoom(t, alice, bob, "public_chat")
	bob.do(t, "PUT", csV3+"/user/"+bob.id+"/rooms/"+old+"/account_data/m.tag", map[string]any{"tags": map[string]any{"u.x": map[string]any{}}})
	bob.do(t, "PUT", csV3+"/directory/room/%23bobs:"+bob.s.cfg.ServerName, map[string]any{"room_id": old})
	bob.do(t, "PUT", csV3+"/pushrules/global/room/"+old, map[string]any{"actions": []any{"notify"}})
	room := upgrade(t, alice, old, "12", nil)
	waitFor(t, "tombstone at bob's", func() bool {
		return stateString(bob.s.db, old, "m.room.tombstone", "", "replacement_room") == room
	})
	if code, res := bob.do(t, "POST", csV3+"/join/"+room+"?via="+alice.s.cfg.ServerName, map[string]any{}); code != 200 {
		t.Fatalf("bob following: %d %v", code, res)
	}
	if code, _ := bob.do(t, "GET", csV3+"/user/"+bob.id+"/rooms/"+room+"/account_data/m.tag", nil); code != 200 {
		t.Error("bob's tag didn't follow")
	}
	if findRule(loadPushRules(bob.s.db, bob.id).Global["room"], room) < 0 {
		t.Error("bob's notification rule didn't follow")
	}
	if _, d := bob.do(t, "GET", csV3+"/directory/room/%23bobs:"+bob.s.cfg.ServerName, nil); d["room_id"] != room {
		t.Errorf("bob's alias leads to %v", d["room_id"])
	}
	m := bob.send(t, room, "moved")
	waitFor(t, "bob's message", func() bool { return hasEvent(alice.s, m) })
	assertSameState(t, alice.s, bob.s, room)
	assertSameState(t, alice.s, bob.s, old)
	checkGraph(t, bob.s, room)
}
