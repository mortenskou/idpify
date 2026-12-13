package totp

import (
	"bytes"
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcSecret is the shared secret of the RFC 4226 and RFC 6238 (SHA-1) test
// vectors, the ASCII string "12345678901234567890".
var rfcSecret = []byte("12345678901234567890")

const (
	rfcSecretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	// seed is the fixed secret used by the end-to-end tests.
	seed = "JBSWY3DPEHPK3PXP"
)

// RFC 4226 Appendix D: HOTP values for counters 0..9.
func TestRFC4226HOTP(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for counter, w := range want {
		if got := CodeAt(rfcSecret, int64(counter)); got != w {
			t.Errorf("counter %d: got %s, want %s", counter, got, w)
		}
	}
}

// RFC 6238 Appendix B, SHA-1 rows. The RFC lists 8-digit codes; a 6-digit
// code is the same value modulo 10^6, i.e. the last six digits.
// Spec: sign-in / Published test vectors
func TestRFC6238AppendixB(t *testing.T) {
	cases := []struct {
		unix    int64
		step    int64 // the T value from the table
		totp8   string
		utcTime string
	}{
		{59, 0x1, "94287082", "1970-01-01 00:00:59"},
		{1111111109, 0x23523EC, "07081804", "2005-03-18 01:58:29"},
		{1111111111, 0x23523ED, "14050471", "2005-03-18 01:58:31"},
		{1234567890, 0x273EF07, "89005924", "2009-02-13 23:31:30"},
		{2000000000, 0x3F940AA, "69279037", "2033-05-18 03:33:20"},
		{20000000000, 0x27BC86AA, "65353130", "2603-10-11 11:33:20"},
	}
	for _, c := range cases {
		at := time.Unix(c.unix, 0)
		if got := at.UTC().Format("2006-01-02 15:04:05"); got != c.utcTime {
			t.Fatalf("test table inconsistent: %d is %s, not %s", c.unix, got, c.utcTime)
		}
		if got := Counter(at); got != c.step {
			t.Errorf("Counter(%d) = %#x, want %#x", c.unix, got, c.step)
		}
		want := c.totp8[2:]
		if got := CodeAt(rfcSecret, c.step); got != want {
			t.Errorf("CodeAt(T=%#x) = %s, want %s", c.step, got, want)
		}
		got, err := Code(rfcSecretB32, at)
		if err != nil || got != want {
			t.Errorf("Code(%d) = %s, %v; want %s", c.unix, got, err, want)
		}
		if step, ok := Validate(rfcSecretB32, want, at, 0, 0); !ok || step != c.step {
			t.Errorf("Validate(%d) = %d, %v", c.unix, step, ok)
		}
	}
}

func TestCodeFormat(t *testing.T) {
	// Codes are always six digits; leading zeros are kept (RFC 6238 vectors
	// 081804 and 005924 above start with zeros).
	for c := range int64(300) {
		code := CodeAt(rfcSecret, c)
		if len(code) != Digits || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("counter %d: code %q", c, code)
		}
	}
	// The code depends on the secret.
	if CodeAt(rfcSecret, 1) == CodeAt([]byte("12345678901234567891"), 1) {
		t.Error("different secrets give the same code")
	}
}

func TestCounter(t *testing.T) {
	for unix, want := range map[int64]int64{0: 0, 29: 0, 30: 1, 59: 1, 60: 2, 1234567890: 41152263} {
		if got := Counter(time.Unix(unix, 999)); got != want {
			t.Errorf("Counter(%d) = %d, want %d", unix, got, want)
		}
	}
	// The time zone does not matter.
	at := time.Unix(1234567890, 0)
	if Counter(at.In(time.FixedZone("x", 5*3600))) != Counter(at.UTC()) {
		t.Error("Counter depends on the time zone")
	}
}

func TestNewSecret(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		s := NewSecret()
		if len(s) != 32 || strings.ContainsAny(s, "= ") || s != strings.ToUpper(s) {
			t.Fatalf("NewSecret() = %q", s)
		}
		raw, err := base32.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != 20 {
			t.Fatalf("NewSecret() = %q: %d bytes, %v", s, len(raw), err)
		}
		// Our own decoder accepts what we generate.
		if b, err := DecodeSecret(s); err != nil || !bytes.Equal(b, raw) {
			t.Fatalf("DecodeSecret(NewSecret()) = %x, %v", b, err)
		}
		if seen[s] {
			t.Fatalf("NewSecret() repeated %q", s)
		}
		seen[s] = true
	}
}

func TestDecodeSecret(t *testing.T) {
	want := []byte("Hello!\xde\xad\xbe\xef") // JBSWY3DPEHPK3PXP
	for _, in := range []string{
		"JBSWY3DPEHPK3PXP",
		"jbswy3dpehpk3pxp",
		"JBSW Y3DP EHPK 3PXP",
		"  jbsw y3dp ehpk 3pxp \n",
		"JBSWY3DPEHPK3PXP====",
		"JBSWY3DPEHPK3PXP=",
	} {
		got, err := DecodeSecret(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("DecodeSecret(%q) = %x, %v; want %x", in, got, err, want)
		}
	}
	// With padding that the encoding actually needs.
	if got, err := DecodeSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQ==="); err != nil || string(got) != "123456789012345678" {
		t.Errorf("padded secret: %q, %v", got, err)
	}
	if got, err := DecodeSecret(rfcSecretB32); err != nil || !bytes.Equal(got, rfcSecret) {
		t.Errorf("RFC secret: %q, %v", got, err)
	}

	for in, wantErr := range map[string]string{
		"":                     "too short",
		"   ":                  "too short",
		"====":                 "too short",
		"JBSWY3DP":             "too short",        // 5 bytes
		"JBSWY3DPEHPK3PX":      "too short",        // 9 bytes
		"JBSWY3DPEHPK3PX1":     "not valid base32", // 1 is not in the alphabet
		"JBSWY3DPEHPK3PX8":     "not valid base32",
		"JBSWY3DP-EHPK-3PXP":   "not valid base32",
		"JBSWY3DP=EHPK3PXP":    "not valid base32", // padding in the middle
		"12345678901234567890": "not valid base32",
		"JBSWY3DPEHPK3PXP\x00": "not valid base32",
	} {
		got, err := DecodeSecret(in)
		if err == nil || got != nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("DecodeSecret(%q) = %x, %v; want error containing %q", in, got, err, wantErr)
		}
	}
}

func TestCode(t *testing.T) {
	at := time.Unix(1234567890, 0)
	// Formatting differences in the secret do not change the code.
	want, err := Code(seed, at)
	if err != nil {
		t.Fatal(err)
	}
	if want != CodeAt([]byte("Hello!\xde\xad\xbe\xef"), 41152263) {
		t.Errorf("Code(seed) = %s", want)
	}
	for _, s := range []string{"jbswy3dpehpk3pxp", "JBSW Y3DP EHPK 3PXP", "JBSWY3DPEHPK3PXP===="} {
		if got, err := Code(s, at); err != nil || got != want {
			t.Errorf("Code(%q) = %s, %v; want %s", s, got, err, want)
		}
	}
	// The code is constant within a 30 second step and changes with the step.
	if got, _ := Code(seed, time.Unix(1234567890+29, 0)); got != want {
		t.Errorf("code changed within one step: %s vs %s", got, want)
	}
	if a, _ := Code(rfcSecretB32, time.Unix(59, 0)); a != "287082" {
		t.Errorf("t=59: %s", a)
	}
	if a, _ := Code(rfcSecretB32, time.Unix(60, 0)); a != "359152" { // RFC 4226 counter 2
		t.Errorf("t=60: %s", a)
	}
	for _, bad := range []string{"", "short", "not base32 at all!!", "JBSWY3DP"} {
		if got, err := Code(bad, at); err == nil || got != "" {
			t.Errorf("Code(%q) = %q, %v", bad, got, err)
		}
	}
}

// Spec: sign-in / Code from the neighbouring period
// Spec: sign-in / Code from two periods away
// Spec: sign-in / Code typed with spaces
// Spec: sign-in / Earlier period after a later one
func TestValidate(t *testing.T) {
	// Steps 0..9 of the RFC 4226 secret; "now" is step 5.
	hotp := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	now := time.Unix(5*Period+7, 0)
	cases := []struct {
		name     string
		secret   string
		code     string
		skew     int
		lastUsed int64
		wantStep int64
		wantOK   bool
	}{
		{"current step", rfcSecretB32, hotp[5], 1, 0, 5, true},
		{"current step without skew", rfcSecretB32, hotp[5], 0, 0, 5, true},
		{"previous step within skew", rfcSecretB32, hotp[4], 1, 0, 4, true},
		{"next step within skew", rfcSecretB32, hotp[6], 1, 0, 6, true},
		{"previous step without skew", rfcSecretB32, hotp[4], 0, 0, 0, false},
		{"next step without skew", rfcSecretB32, hotp[6], 0, 0, 0, false},
		{"two steps back, skew 1", rfcSecretB32, hotp[3], 1, 0, 0, false},
		{"two steps ahead, skew 1", rfcSecretB32, hotp[7], 1, 0, 0, false},
		{"two steps back, skew 2", rfcSecretB32, hotp[3], 2, 0, 3, true},
		{"two steps ahead, skew 2", rfcSecretB32, hotp[7], 2, 0, 7, true},
		{"negative skew matches nothing", rfcSecretB32, hotp[5], -1, 0, 0, false},

		{"replay of the current step", rfcSecretB32, hotp[5], 1, 5, 0, false},
		{"older step after a newer one was used", rfcSecretB32, hotp[4], 1, 5, 0, false},
		{"older step equal to last used", rfcSecretB32, hotp[4], 1, 4, 0, false},
		{"current step after previous was used", rfcSecretB32, hotp[5], 1, 4, 5, true},
		{"next step after current was used", rfcSecretB32, hotp[6], 1, 5, 6, true},
		{"everything in the window already used", rfcSecretB32, hotp[6], 1, 6, 0, false},
		{"last used far in the future", rfcSecretB32, hotp[5], 1, 1 << 40, 0, false},
		{"negative last used", rfcSecretB32, hotp[5], 1, -1, 5, true},

		{"code with spaces", rfcSecretB32, " 254 676 ", 1, 0, 5, true},
		{"secret in lower case with spaces", "gezd gnbv gy3t qojq gezd gnbv gy3t qojq", hotp[5], 1, 0, 5, true},

		{"wrong code", rfcSecretB32, "000000", 1, 0, 0, false},
		{"off by one digit", rfcSecretB32, "254677", 1, 0, 0, false},
		{"empty code", rfcSecretB32, "", 1, 0, 0, false},
		{"too short", rfcSecretB32, "25467", 1, 0, 0, false},
		{"too long", rfcSecretB32, "2546760", 1, 0, 0, false},
		{"8 digit variant", rfcSecretB32, "94254676", 1, 0, 0, false},
		{"not digits", rfcSecretB32, "abcdef", 1, 0, 0, false},
		{"code of another secret", seed, hotp[5], 1, 0, 0, false},
		{"invalid secret", "not-base32!", hotp[5], 1, 0, 0, false},
		{"secret too short", "JBSWY3DP", hotp[5], 1, 0, 0, false},
		{"empty secret", "", hotp[5], 1, 0, 0, false},
	}
	for _, c := range cases {
		step, ok := Validate(c.secret, c.code, now, c.skew, c.lastUsed)
		if ok != c.wantOK || step != c.wantStep {
			t.Errorf("%s: Validate = %d, %v; want %d, %v", c.name, step, ok, c.wantStep, c.wantOK)
		}
	}
}

// A code is accepted once: feeding the returned step back as lastUsed blocks
// the same code, while the following step's code still works.
func TestValidateReplaySequence(t *testing.T) {
	now := time.Unix(1234567890, 0)
	code, err := Code(seed, now)
	if err != nil {
		t.Fatal(err)
	}
	step, ok := Validate(seed, code, now, 1, 0)
	if !ok || step != Counter(now) {
		t.Fatalf("first use: %d, %v", step, ok)
	}
	// Same code again, a little later within the skew window.
	for _, later := range []time.Duration{0, 10 * time.Second, 30 * time.Second} {
		if s, ok := Validate(seed, code, now.Add(later), 1, step); ok {
			t.Errorf("replay after %v accepted (step %d)", later, s)
		}
	}
	next, _ := Code(seed, now.Add(Period*time.Second))
	step2, ok := Validate(seed, next, now.Add(Period*time.Second), 1, step)
	if !ok || step2 != step+1 {
		t.Errorf("next code: %d, %v", step2, ok)
	}
	// And the first code stays dead.
	if _, ok := Validate(seed, code, now.Add(Period*time.Second), 1, step2); ok {
		t.Error("old code accepted after a newer one")
	}
}

func TestURI(t *testing.T) {
	uri := URI("Test IdP", "alice@example.test", seed)
	if want := "otpauth://totp/Test%20IdP:alice@example.test?algorithm=SHA1&digits=6&issuer=Test+IdP&period=30&secret=" + seed; uri != want {
		t.Errorf("URI = %s\n     want %s", uri, want)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Test IdP:alice@example.test" {
		t.Errorf("scheme %q host %q path %q", u.Scheme, u.Host, u.Path)
	}
	q := u.Query()
	want := url.Values{"secret": {seed}, "issuer": {"Test IdP"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	if len(q) != len(want) {
		t.Errorf("query %v", q)
	}
	for k, v := range want {
		if q.Get(k) != v[0] {
			t.Errorf("query %s = %q, want %q", k, q.Get(k), v[0])
		}
	}
	// The advertised parameters are the ones the implementation uses.
	if q.Get("digits") != "6" || Digits != 6 || q.Get("period") != "30" || Period != 30 {
		t.Error("URI parameters do not match the package constants")
	}

	// Characters that would break the label or the query are escaped and
	// survive a round trip through a URL parser.
	uri = URI("ACME & Co/East?", "bob/the builder#1?x=y&z", "GEZDGNBVGY3TQOJQ")
	u, err = url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/ACME & Co/East?:bob/the builder#1?x=y&z" || u.Fragment != "" {
		t.Errorf("path %q fragment %q", u.Path, u.Fragment)
	}
	if strings.Count(uri, "?") != 1 || strings.Contains(uri, "#") || strings.Contains(uri, " ") {
		t.Errorf("unescaped delimiter in %s", uri)
	}
	if got := u.Query(); got.Get("issuer") != "ACME & Co/East?" || got.Get("secret") != "GEZDGNBVGY3TQOJQ" || len(got) != 5 {
		t.Errorf("query %v", got)
	}
}
