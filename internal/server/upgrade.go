package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
)

// Room upgrades: a new room of another version takes over from the old one,
// which gets a tombstone pointing at it. Members follow by joining the new
// room; their apps offer that, and may send them invites.

// upgradedState is what the new room copies (power levels, aliases and bans
// are handled apart). Pinned messages stay behind: they are in the old room.
var upgradedState = []string{"m.room.join_rules", "m.room.history_visibility", "m.room.guest_access", "m.room.encryption",
	"m.room.server_acl", "m.room.name", "m.room.topic", "m.room.avatar"}

func (s *Server) hUpgradeRoom(w http.ResponseWriter, r *http.Request, sess *Session) (any, error) {
	var req struct {
		NewVersion string `json:"new_version"`
		Creators   any    `json:"additional_creators"`
	}
	if err := readJSON(r, &req); err != nil {
		return nil, err
	}
	if req.NewVersion == "" {
		return nil, errf(400, "M_MISSING_PARAM", "new_version is required")
	}
	rules, ok := rulesFor(req.NewVersion)
	if !ok {
		return nil, errf(400, "M_UNSUPPORTED_ROOM_VERSION", "supported room versions: %s", strings.Join(supportedRoomVersions, ", "))
	}
	if !rules.creatorPower {
		req.Creators = nil
	} else if req.Creators != nil && !validCreators(req.Creators) {
		return nil, errInvalidParam("additional_creators must be an array of user IDs")
	}
	newRoom := ""
	err := s.write(func(tx *sql.Tx) (err error) {
		newRoom, err = s.upgradeRoom(tx, sess.UserID, r.PathValue("roomId"), req.NewVersion, rules, req.Creators)
		return err
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"replacement_room": newRoom}, nil
}

// refused: the rules said no. Nothing was stored, so the transaction can go on.
func refused(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == http.StatusForbidden
}

func (s *Server) upgradeRoom(tx *sql.Tx, me, oldRoom, version string, rules roomRules, extraCreators any) (string, error) {
	if _, ok := getRoomInfo(tx, oldRoom); !ok {
		return "", errNotFound("room not found")
	}
	if m, _ := getMembership(tx, oldRoom, me); m != "join" {
		return "", errForbidden("you are not joined to this room")
	}
	oldCreate, err := getStateEvent(tx, oldRoom, "m.room.create", "")
	if err != nil {
		return "", err
	}
	if oldCreate == nil {
		return "", errNotFound("room not found")
	}
	// The same request again (its answer got lost): don't make a second room.
	if tomb, _ := getStateEvent(tx, oldRoom, "m.room.tombstone", ""); tomb != nil && tomb.Sender == me {
		id, _ := contentOf(tomb)["replacement_room"].(string)
		if roomVersionIs(tx, id, version) && predecessorOf(tx, id) == oldRoom {
			if m, _ := getMembership(tx, id, me); m == "join" {
				return id, nil
			}
		}
	}

	// the create event
	oldContent := contentOf(oldCreate)
	predecessor := map[string]any{"room_id": oldRoom}
	cc := map[string]any{"room_version": version, "predecessor": predecessor}
	for _, k := range []string{"type", "m.federate"} {
		if v, ok := oldContent[k]; ok {
			cc[k] = v
		}
	}
	if !rules.implicitCreator {
		cc["creator"] = me
	}
	if extraCreators != nil {
		cc["additional_creators"] = extraCreators
	}
	fed := 0
	if v, set := cc["m.federate"]; s.cfg.Federation && (!set || v == true) {
		fed = 1
	}
	create, err := s.newCreateEvent(tx, rules, me, cc, fed == 1)
	if err != nil {
		return "", err
	}
	newRoom := create.RoomID

	// the old room points here; this is also the check that the user may upgrade it
	tomb := s.newEvent(oldRoom, me, "m.room.tombstone", sp(""),
		map[string]any{"body": "This room has been replaced", "replacement_room": newRoom})
	if err := s.sendEvent(tx, tomb); err != nil {
		return "", err
	}
	if !rules.hashRoomID { // in v12 the create event comes first, so it can't name the tombstone
		predecessor["event_id"] = tomb.EventID
		create.Content = s.newEvent(newRoom, me, create.Type, create.StateKey, cc).Content
	}

	if _, err := tx.Exec("INSERT INTO rooms (room_id, version, creator, published, created_ts, federated) VALUES (?,?,?,0,?,?)",
		newRoom, version, me, nowMS(), fed); err != nil {
		return "", err
	}
	if err := s.storeEvent(tx, create); err != nil {
		return "", err
	}
	store := func(typ, key string, content any) error {
		return s.storeEvent(tx, s.newEvent(newRoom, me, typ, sp(key), content))
	}
	if err := store("m.room.member", me, s.memberContent(tx, me, "join", nil)); err != nil {
		return "", err
	}
	for _, typ := range upgradedState {
		if e, err := getStateEvent(tx, oldRoom, typ, ""); err != nil {
			return "", err
		} else if e != nil {
			if err := store(typ, "", e.Content); err != nil {
				return "", err
			}
		}
	}
	state, err := currentState(tx, oldRoom)
	if err != nil {
		return "", err
	}
	creators := creatorsOf(rules, create)
	for _, e := range state {
		switch {
		case e.Type == "m.space.child" && len(contentOf(e)) > 0: // empty: taken out of the space
			err = store(e.Type, *e.StateKey, e.Content)
		case e.Type == "m.room.member" && membershipOf(e) == "ban" && !creators[*e.StateKey]:
			ban := map[string]any{"membership": "ban"}
			if reason, ok := contentOf(e)["reason"].(string); ok {
				ban["reason"] = reason
			}
			err = store(e.Type, *e.StateKey, ban)
		}
		if err != nil {
			return "", err
		}
	}
	// Power levels come last: until then the creator can set anything.
	if err := s.upgradePowerLevels(tx, me, oldRoom, newRoom, rules, create, oldCreate); err != nil {
		return "", err
	}
	if err := s.upgradeAliases(tx, me, oldRoom, newRoom); err != nil {
		return "", err
	}
	return newRoom, s.followUpgrade(tx, newRoom, me)
}

// upgradePowerLevels copies the power levels, then silences the old room.
func (s *Server) upgradePowerLevels(tx *sql.Tx, me, oldRoom, newRoom string, rules roomRules, create, oldCreate *Event) error {
	old, err := getStateEvent(tx, oldRoom, "m.room.power_levels", "")
	if err != nil {
		return err
	}
	if old == nil {
		return nil // creators have the power in both rooms
	}
	pl := contentOf(old)
	users, _ := pl["users"].(map[string]any)
	if users == nil {
		users = map[string]any{}
	}
	if rules.creatorPower {
		for u := range creatorsOf(rules, create) {
			delete(users, u)
		}
	} else {
		// creators of a v12 room had no level to copy: put them above everything
		oldRules, _ := rulesFor(roomVersion(tx, oldRoom))
		top := int64(100)
		for _, k := range plTopLevels {
			top = max(top, asLevel(pl[k]))
		}
		events, _ := pl["events"].(map[string]any)
		for _, v := range events {
			top = max(top, asLevel(v))
		}
		for _, v := range users {
			top = max(top, asLevel(v))
		}
		for u := range creatorsOf(oldRules, oldCreate) {
			users[u] = top
		}
	}
	pl["users"] = users
	if err := s.storeEvent(tx, s.newEvent(newRoom, me, "m.room.power_levels", sp(""), pl)); err != nil {
		return err
	}

	quiet := contentOf(old)
	need := max(asLevel(quiet["users_default"])+1, 50)
	changed := false
	for _, k := range []string{"events_default", "invite"} {
		if asLevel(quiet[k]) < need {
			quiet[k], changed = need, true
		}
	}
	if !changed {
		return nil
	}
	// someone may have the power for a tombstone but not for this
	if err := s.sendEvent(tx, s.newEvent(oldRoom, me, "m.room.power_levels", sp(""), quiet)); err != nil && !refused(err) {
		return err
	}
	return nil
}

// upgradeAliases moves this server's aliases to the new room.
func (s *Server) upgradeAliases(tx *sql.Tx, me, oldRoom, newRoom string) error {
	if err := moveDirectoryEntries(tx, oldRoom, newRoom); err != nil {
		return err
	}
	old, err := getStateEvent(tx, oldRoom, "m.room.canonical_alias", "")
	if err != nil || old == nil {
		return err
	}
	// aliases on other servers still lead to the old room, so they stay there
	moved := func(v any) bool {
		a, _ := v.(string)
		var x int
		return a != "" && tx.QueryRow("SELECT 1 FROM aliases WHERE alias = ? AND room_id = ?", a, newRoom).Scan(&x) == nil
	}
	here, there := map[string]any{}, contentOf(old)
	if moved(there["alias"]) {
		here["alias"] = there["alias"]
		delete(there, "alias")
	}
	if alts, ok := there["alt_aliases"].([]any); ok {
		var stay, leave []any
		for _, a := range alts {
			if moved(a) {
				leave = append(leave, a)
			} else {
				stay = append(stay, a)
			}
		}
		delete(there, "alt_aliases")
		if len(stay) > 0 {
			there["alt_aliases"] = stay
		}
		if len(leave) > 0 {
			here["alt_aliases"] = leave
		}
	}
	if len(here) == 0 {
		return nil
	}
	for room, c := range map[string]any{newRoom: here, oldRoom: there} {
		// not worth failing for: the aliases themselves have moved
		if err := s.sendEvent(tx, s.newEvent(room, me, "m.room.canonical_alias", sp(""), c)); err != nil && !refused(err) {
			return err
		}
	}
	return nil
}

func moveDirectoryEntries(tx *sql.Tx, oldRoom, newRoom string) error {
	if _, err := tx.Exec("UPDATE aliases SET room_id = ? WHERE room_id = ?", newRoom, oldRoom); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE rooms SET published = 1 WHERE room_id = ? AND blocked = 0
		AND EXISTS (SELECT 1 FROM rooms WHERE room_id = ? AND published = 1)`, newRoom, oldRoom); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE rooms SET published = 0 WHERE room_id = ?", oldRoom)
	return err
}

func roomVersionIs(q querier, roomID, version string) bool {
	ri, ok := getRoomInfo(q, roomID)
	return ok && ri.version == version
}

// predecessorOf is the room that roomID says it replaces, or "".
func predecessorOf(q querier, roomID string) string {
	create, _ := getStateEvent(q, roomID, "m.room.create", "")
	p, _ := contentOf(create)["predecessor"].(map[string]any)
	id, _ := p["room_id"].(string)
	return id
}

// joinedUpgraded runs after uid joined a room, which may replace another.
func (s *Server) joinedUpgraded(roomID, uid string) {
	if predecessorOf(s.db, roomID) == "" {
		return
	}
	if err := s.write(func(tx *sql.Tx) error { return s.followUpgrade(tx, roomID, uid) }); err != nil {
		log.Printf("upgrade: moving %s's settings to %s: %v", uid, roomID, err)
	}
}

// followUpgrade gives a member of the new room the settings they had for the
// old one: tags, notification rules, direct chat. Both rooms must name each
// other, or anyone could make a room that claims to replace another.
func (s *Server) followUpgrade(tx *sql.Tx, newRoom, uid string) error {
	oldRoom := predecessorOf(tx, newRoom)
	if oldRoom == "" || oldRoom == newRoom || stateString(tx, oldRoom, "m.room.tombstone", "", "replacement_room") != newRoom {
		return nil
	}
	if err := moveDirectoryEntries(tx, oldRoom, newRoom); err != nil { // upgraded on another server
		return err
	}
	data := func(room, typ string) string {
		var c string
		tx.QueryRow("SELECT content FROM account_data WHERE user_id = ? AND room_id = ? AND type = ?", uid, room, typ).Scan(&c)
		return c
	}
	if tags := data(oldRoom, "m.tag"); tags != "" && data(newRoom, "m.tag") == "" {
		if err := s.setAccountData(tx, uid, newRoom, "m.tag", []byte(tags)); err != nil {
			return err
		}
	}

	var direct map[string]any
	json.Unmarshal([]byte(data("", "m.direct")), &direct)
	changed := false
	for who, v := range direct {
		if rooms, ok := v.([]any); ok && slices.Contains(rooms, any(oldRoom)) && !slices.Contains(rooms, any(newRoom)) {
			direct[who], changed = append(rooms, newRoom), true
		}
	}
	if changed {
		b, err := json.Marshal(direct)
		if err != nil {
			return err
		}
		if err := s.setAccountData(tx, uid, "", "m.direct", b); err != nil {
			return err
		}
	}

	if !strings.Contains(data("", "m.push_rules"), oldRoom) {
		return nil
	}
	rs := loadPushRules(tx, uid)
	changed = false
	for _, kind := range []string{"override", "room", "underride"} {
		rules := rs.Global[kind]
		for i := 0; i < len(rules) && len(rules) < maxPushRulesPerKind; i++ {
			b, _ := json.Marshal(rules[i])
			if !strings.Contains(string(b), oldRoom) {
				continue
			}
			var c map[string]any
			json.Unmarshal([]byte(strings.ReplaceAll(string(b), oldRoom, newRoom)), &c)
			id, _ := c["rule_id"].(string)
			if !strings.Contains(id, newRoom) || findRule(rules, id) >= 0 {
				continue // a rule about more than this room, or there already
			}
			i++
			rules, changed = slices.Insert(rules, i, c), true
		}
		rs.Global[kind] = rules
	}
	if !changed {
		return nil
	}
	b, err := json.Marshal(rs)
	if err != nil || len(b) > maxPushRulesBytes {
		return err
	}
	return s.setAccountData(tx, uid, "", "m.push_rules", b)
}
