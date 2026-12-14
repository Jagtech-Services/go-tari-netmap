package storage

import (
	"slices"
	"testing"
)

func TestListNodesStableAddressTies(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	// Distinct keys can share an endpoint or have no address at all.
	// Each group must stay in ID order across independent page queries.
	var want []string
	for _, address := range []string{"", "same.invalid:1"} {
		var group []string
		for range 20 {
			key := []byte{byte(len(want) + len(group) + 1)}
			var n Node
			var err error
			if address == "" {
				n, err = s.UpsertConfirmedNodeByPubKey(ctx, key, DiscoverySourceP2P)
			} else {
				n, err = s.UpsertConfirmedNode(ctx, address, key, DiscoverySourceP2P)
			}
			if err != nil {
				t.Fatal(err)
			}
			group = append(group, n.ID.String())
		}
		slices.Sort(group)
		want = append(want, group...)
	}
	for offset, id := range want {
		page, err := s.ListNodes(ctx, NodeFilter{Limit: 1, Offset: offset})
		if err != nil || len(page) != 1 || page[0].ID.String() != id {
			t.Fatalf("offset %d: page=%+v err=%v, want ID %s", offset, page, err, id)
		}
	}
}
