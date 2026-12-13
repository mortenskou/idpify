package config

import "testing"

// Spec: saml / Settings stored
func TestLoadEncryptedIdentifierSettings(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "service_providers": [
		{"entity_id": "https://a.test", "acs_urls": ["https://a.test/acs"], "encrypt_nameid": true, "encrypt_attributes": true},
		{"entity_id": "https://b.test", "acs_urls": ["https://b.test/acs"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a, b := c.ServiceProviders[0], c.ServiceProviders[1]
	if !a.EncryptNameID || !a.EncryptAttributes || a.EncryptAssertions {
		t.Errorf("explicit: %+v", a)
	}
	if b.EncryptNameID || b.EncryptAttributes {
		t.Errorf("defaults are not off: %+v", b)
	}
}

// Spec: saml / Not published by default
func TestLoadSAMLPublishEncryptionKey(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.SAML.PublishEncryptionKey {
		t.Fatal("published by default")
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "saml": {"publish_encryption_key": true}}`))
	if err != nil || !c.SAML.PublishEncryptionKey {
		t.Fatalf("explicit: %v", err)
	}
	if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, "saml": {"publish_encryption_keys": true}}`)); err == nil {
		t.Fatal("unknown key in saml accepted")
	}
}
