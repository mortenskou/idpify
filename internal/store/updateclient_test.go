package store

import (
	"errors"
	"testing"
)

func TestUpdateClient(t *testing.T) {
	t.Parallel()
	eachMode(t, func(t *testing.T, s *Store) {
		if err := s.PutClient(&Client{ID: "app", Secret: "s", RedirectURIs: []string{"http://a.test/cb"}}, true); err != nil {
			t.Fatal(err)
		}
		created, _ := s.Client("app")
		// The callback sees the stored client and changes only what it sets.
		c, _ := s.Client("app")
		c.MFA = MFARequired
		if err := s.PutClient(c, false); err != nil {
			t.Fatal(err)
		}
		upd, err := s.UpdateClient("app", func(x *Client) error {
			if x.MFA != MFARequired {
				t.Errorf("callback saw MFA %q", x.MFA)
			}
			x.RedirectURIs = []string{"http://a.test/new"}
			return nil
		})
		got, _ := s.Client("app")
		if err != nil || upd.RedirectURIs[0] != "http://a.test/new" || got.MFA != MFARequired || got.RedirectURIs[0] != "http://a.test/new" ||
			!got.CreatedAt.Equal(created.CreatedAt) {
			t.Fatalf("UpdateClient: %+v, %v; stored %+v", upd, err, got)
		}
		// An error changes nothing; an unknown client is ErrNotFound.
		boom := errors.New("boom")
		if _, err := s.UpdateClient("app", func(x *Client) error { x.MFA = MFANone; return boom }); !errors.Is(err, boom) {
			t.Errorf("callback error: %v", err)
		}
		if got, _ := s.Client("app"); got.MFA != MFARequired {
			t.Errorf("failed update changed the client: %+v", got)
		}
		if _, err := s.UpdateClient("missing", func(*Client) error { t.Error("called for an unknown client"); return nil }); !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown client: %v", err)
		}
	})
}
