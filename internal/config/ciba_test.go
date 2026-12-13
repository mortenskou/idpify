package config

import (
	"strings"
	"testing"
	"time"
)

func TestCIBADefaults(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.CIBA.Enabled || c.CIBA.Interval.Duration != 5*time.Second || c.CIBA.RequestLifetime.Duration != 5*time.Minute {
		t.Errorf("ciba defaults: %+v", c.CIBA)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "ciba": {"enabled": true, "interval": "1s", "request_lifetime": "2s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.CIBA.Enabled || c.CIBA.Interval.Duration != time.Second || c.CIBA.RequestLifetime.Duration != 2*time.Second {
		t.Errorf("ciba values: %+v", c.CIBA)
	}
}

// Spec: decoupled-flows / Invalid CIBA timing settings
func TestCIBAInvalidTiming(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"interval": "500ms"}`:                         "ciba.interval",
		`{"interval": "0s"}`:                            "ciba.interval",
		`{"interval": "5s", "request_lifetime": "5s"}`:  "ciba.request_lifetime",
		`{"request_lifetime": "3s"}`:                    "ciba.request_lifetime",
		`{"request_lifetime": "0s"}`:                    "ciba.request_lifetime",
		`{"interval": "-1s", "request_lifetime": "1m"}`: "ciba.interval",
	} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "ciba": `+body+`}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one naming %s", body, err, want)
		}
	}
}

func cibaClient(extra string) string {
	return `{` + minimalAdmin + `, "clients": [{"client_id": "bank", "client_secret": "s", "redirect_uris": ["http://bank.test/cb"]` + extra + `}]}`
}

func TestCIBAClientFields(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, cibaClient(`, "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "http://bank.test/cb", "backchannel_user_code_parameter": false`)))
	if err != nil {
		t.Fatal(err)
	}
	if cl := c.Clients[0]; cl.BackchannelTokenDeliveryMode != "ping" || cl.BackchannelClientNotificationEndpoint != "http://bank.test/cb" {
		t.Fatalf("client: %+v", cl)
	}
	// poll is the default and may be written; a poll client may keep an
	// endpoint from an earlier ping setting.
	for _, extra := range []string{`, "backchannel_token_delivery_mode": "poll"`, `, "backchannel_token_delivery_mode": "poll", "backchannel_client_notification_endpoint": "http://bank.test/cb"`, ``} {
		if _, err := Load(writeConfig(t, cibaClient(extra))); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

// Spec: decoupled-flows / Invalid delivery settings
func TestCIBAInvalidDeliverySettings(t *testing.T) {
	t.Parallel()
	for extra, want := range map[string]string{
		`, "backchannel_token_delivery_mode": "push", "backchannel_client_notification_endpoint": "http://bank.test/cb"`:   "backchannel_token_delivery_mode",
		`, "backchannel_token_delivery_mode": "ping"`:                                                                      "backchannel_client_notification_endpoint",
		`, "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "ftp://bank.test/cb"`:    "backchannel_client_notification_endpoint",
		`, "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "http://bank.test/cb#x"`: "backchannel_client_notification_endpoint",
		`, "backchannel_user_code_parameter": true`:                                                                        "backchannel_user_code_parameter",
	} {
		_, err := Load(writeConfig(t, cibaClient(extra)))
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), `client "bank"`) {
			t.Errorf("%s: error %v, want one naming the client and %s", extra, err, want)
		}
	}
}

// Spec: decoupled-flows / Broken pings
// (the fault names in the configuration)
func TestCIBAFaultNames(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"ciba_ping_wrong_token", "ciba_ping_missing"} {
		c, err := Load(writeConfig(t, cibaClient(`, "fault": "`+f+`"`)))
		if err != nil || c.Clients[0].Fault != f {
			t.Errorf("fault %s: %v", f, err)
		}
	}
}
