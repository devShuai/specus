package peermesh

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/devShuai/specus/implementations/go/server/internal/store"
)

func TestCatalogCarriesCurrentEgressIPv6TargetAnnouncement(t *testing.T) {
	cases := []struct {
		name        string
		status      string
		version     int
		declared    bool
		olderTrue   bool
		foreignTrue bool
		want        bool
	}{
		{"online announced", "NETTY_ONLINE", 1, true, false, false, true},
		{"online false", "NETTY_ONLINE", 1, false, false, false, false},
		{"disconnected declaration", "DISCONNECTED", 1, true, false, false, false},
		{"HTTP authentication is not online", "HTTP_AUTHENTICATED", 1, true, false, false, false},
		{"zero version declaration", "NETTY_ONLINE", 0, true, false, false, false},
		{"newer false does not borrow older true", "NETTY_ONLINE", 1, false, true, false, false},
		{"newer old client clears capability", "NETTY_ONLINE", 0, false, true, false, false},
		{"another tenant cannot lend capability", "NETTY_ONLINE", 1, false, false, true, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			service, db := newEgressTestService(t)
			consumer := insertPeerClient(t, db, 1001, "tenant-a", "alice", "ipv6-consumer")
			egress := insertPeerClient(t, db, 1002, "tenant-a", "alice", "ipv6-egress")
			insertPeerDevice(t, db, consumer, "100.96.0.10", "consumer-key")
			insertPeerDevice(t, db, egress, "100.96.0.11", "egress-key")
			upsertTestPolicy(t, service, egress.ID, []int64{consumer.ID}, true)
			now := time.Now().UTC()
			insert := func(id int64, tenant, status string, version int, declared bool, connected time.Time) {
				t.Helper()
				session := store.ClientSession{
					ID: id, TenantID: tenant, ClientID: egress.ID, ClientName: egress.ClientName,
					TokenHash: fmt.Sprintf("ipv6-announcement-%d", id), Status: status,
					MachineFingerprint: "fixture-machine", OSUser: "fixture-user",
					ClientEgressVersion: version, HTTPLoginAt: connected,
					NettyConnectedAt: &connected, ExpiresAt: now.Add(time.Hour),
				}
				// Legacy models ignore this unknown field, reproducing the lost
				// declaration without requiring the production change to compile.
				declaration := fmt.Sprintf(`{"ClientEgressIPv6Targets":%t}`, declared)
				if err := json.Unmarshal([]byte(declaration), &session); err != nil {
					t.Fatal(err)
				}
				if err := db.InsertClientSession(ctx, session); err != nil {
					t.Fatal(err)
				}
			}
			if test.olderTrue {
				insert(91, "tenant-a", "NETTY_ONLINE", 1, true, now.Add(-time.Minute))
			}
			insert(92, "tenant-a", test.status, test.version, test.declared, now)
			if test.foreignTrue {
				insert(93, "tenant-b", "NETTY_ONLINE", 1, true, now.Add(time.Second))
			}
			catalog, err := service.BuildEgressCatalog(ctx, consumer, capableClient())
			if err != nil {
				t.Fatal(err)
			}
			if len(catalog.Egresses) != 1 || catalog.Egresses[0].ClientID != egress.ID {
				t.Fatalf("unexpected catalog: %+v", catalog)
			}
			if got := catalog.Egresses[0].IPv6TargetCapable; got != test.want {
				t.Fatalf("catalog ipv6TargetCapable = %v, want %v", got, test.want)
			}
		})
	}
}

func TestEgressCatalogFollowsTransferredGatewayAndItsCurrentIPv6Announcement(t *testing.T) {
	ctx := t.Context()
	service, db := newEgressTestService(t)
	alice := insertPeerClient(t, db, 1001, "tenant-a", "alice", "alice-laptop")
	bob := insertPeerClient(t, db, 1002, "tenant-a", "bob", "bob-laptop")
	gateway := insertPeerClient(t, db, 1003, "tenant-a", "alice", "gateway")
	insertPeerDevice(t, db, alice, "100.96.0.10", "alice-key")
	insertPeerDevice(t, db, bob, "100.96.0.11", "bob-key")
	insertPeerDevice(t, db, gateway, "100.96.0.12", "gateway-key")
	upsertTestPolicy(t, service, gateway.ID, []int64{alice.ID, bob.ID}, true)
	announce := func(id int64, ipv6 bool, at time.Time) {
		t.Helper()
		if err := db.InsertClientSession(ctx, store.ClientSession{
			ID: id, TenantID: gateway.TenantID, ClientID: gateway.ID, ClientName: gateway.ClientName,
			TokenHash: fmt.Sprintf("gateway-session-%d", id), Status: "NETTY_ONLINE",
			HTTPLoginAt: at, NettyConnectedAt: &at, ExpiresAt: at.Add(time.Hour),
			ClientEgressVersion: 1, ClientEgressIPv6Targets: ipv6,
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(client store.ClientAccount, visible, ipv6 bool) {
		t.Helper()
		catalog, err := service.BuildEgressCatalog(ctx, client, capableClient())
		if err != nil {
			t.Fatal(err)
		}
		if !visible && len(catalog.Egresses) == 0 {
			return
		}
		if !visible || len(catalog.Egresses) != 1 || catalog.Egresses[0].ClientID != gateway.ID ||
			catalog.Egresses[0].IPv6TargetCapable != ipv6 {
			t.Fatalf("unexpected catalog for %s: %+v", client.ClientName, catalog.Egresses)
		}
	}
	now := time.Now().UTC()
	announce(91, true, now)
	check(alice, true, true)
	check(bob, false, false)
	transferOwnershipFixture(t, db, gateway.ID, 951002)
	check(alice, false, false)
	check(bob, true, true)
	announce(92, false, now.Add(time.Second))
	check(bob, true, false)
	check(alice, false, false)
}
