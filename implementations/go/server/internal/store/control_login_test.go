package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRecordOnlineControlLoginCommitsOnceAndRollsBackAsAUnit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control-login.db")
	db, err := Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	now := time.Now().UTC()
	seedSession(t, db, 1, "HTTP_AUTHENTICATED", now, time.Time{}, now.Add(time.Hour))
	channel := "physical-1"
	record := ConnectionRecord{ClientName: "machine", ChannelID: &channel, ConnectedAt: now, Success: true}
	login := func(id int64) (int64, error) {
		return db.RecordOnlineControlLogin(ctx, record, id, "NETTY_ONLINE", channel, "127.0.0.1")
	}
	if _, err := login(2); !errors.Is(err, ErrMarkSessionOnline) {
		t.Fatalf("missing session: %v", err)
	}
	if _, err := db.sql.Exec("CREATE TRIGGER reject_audit BEFORE INSERT ON specus_connection_record BEGIN SELECT RAISE(ABORT,'audit write failed'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := login(1); err == nil || errors.Is(err, ErrMarkSessionOnline) {
		t.Fatalf("expected audit error: %v", err)
	}
	session, err := db.GetClientSession(ctx, 1)
	if err != nil || session.Status != "HTTP_AUTHENTICATED" {
		t.Fatalf("failed login changed session: %+v, %v", session, err)
	}
	var count int
	if err := db.sql.QueryRow("SELECT count(*) FROM specus_connection_record").Scan(&count); err != nil || count != 0 {
		t.Fatalf("unexpected audit: %d, %v", count, err)
	}
	if _, err := db.sql.Exec("DROP TRIGGER reject_audit"); err != nil {
		t.Fatal(err)
	}
	before := sqliteCompatibilityChangeCounter(t, db.sql, path)
	id, err := login(1)
	if err != nil {
		t.Fatal(err)
	}
	if delta := sqliteCompatibilityChangeCounter(t, db.sql, path) - before; delta != 1 {
		t.Fatalf("login took %d durable commits", delta)
	}
	session, err = db.GetClientSession(ctx, 1)
	if err != nil || session.Status != "NETTY_ONLINE" || session.ChannelID == nil || *session.ChannelID != channel {
		t.Fatalf("session not online: %+v, %v", session, err)
	}
	saved, err := db.GetConnectionRecord(ctx, id)
	if err != nil || !saved.Success || saved.ChannelID == nil || *saved.ChannelID != channel {
		t.Fatalf("missing successful audit: %+v, %v", saved, err)
	}
}
