package server

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The janitor's sweep drops expired entries from every cache (openspec
// change sweep-every-cache).

// Spec: sessions-and-logout / Every cache is swept
func TestSweepEveryCache(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	clk := e.clock()
	s := e.srv
	s.userinfoClaims.put("tok", []string{"email"}, time.Minute)
	s.signInLinks.put("link", &signInLink{}, time.Minute)
	clk.add(2 * time.Minute)
	s.sweep()
	for name, n := range map[string]int{"userinfoClaims": len(s.userinfoClaims.m), "signInLinks": len(s.signInLinks.m)} {
		if n != 0 {
			t.Errorf("%s keeps %d expired entries after a sweep", name, n)
		}
	}

	// Every cache of the server is in sweep.
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)func \(s \*Server\) sweep\(\) \{(.*?)\n\}`).FindSubmatch(src)
	if body == nil {
		t.Fatal("sweep not found in server.go")
	}
	typ := reflect.TypeOf(Server{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		if strings.HasPrefix(f.Type.String(), "*server.cache[") && !strings.Contains(string(body[1]), "s."+f.Name+".sweep()") {
			t.Errorf("cache %s is not swept", f.Name)
		}
	}
}
