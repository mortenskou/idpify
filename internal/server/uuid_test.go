package server

import "testing"

// Vectors from Python's uuid module, an independent implementation of
// RFC 9562 name-based (version 5) UUIDs:
//
//	python3 -I -c 'import uuid; print(uuid.uuid5(uuid.UUID(ns), name))'
func TestNameUUID(t *testing.T) {
	t.Parallel()
	for _, v := range [][3]string{
		{"6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", "alice-1", "61932ebc-c00d-5149-aa41-a82009d94e3d"},
		{"6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", "bob-1", "c1ce67f5-9915-5ba8-bbf1-a53f647801fd"},
		{"6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", "07a01afcbaf189bb9ac6e90e", "cdeb03d6-4ae6-5360-b260-2a0307d3c478"},
		{"0b5e6a3c-1d2f-4e5a-9b8c-7d6e5f4a3b2c", "alice-1", "f6d42249-9c48-52ef-a241-c28c4842ac0d"},
		{"6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", "ÆØÅ", "95be9e9f-3a2d-545e-965e-b0044c2220f3"},
	} {
		if got := nameUUID(v[0], v[1]); got != v[2] {
			t.Errorf("nameUUID(%s, %q) = %s, want %s", v[0], v[1], got, v[2])
		}
	}
	// objectID keeps an ID that already is a GUID, in lower case.
	if got := objectID(tenant, "0B5E6A3C-1D2F-4E5A-9B8C-7D6E5F4A3B2C"); got != "0b5e6a3c-1d2f-4e5a-9b8c-7d6e5f4a3b2c" {
		t.Errorf("objectID of a GUID: %s", got)
	}
	if got := objectID(tenant, "alice-1"); got != "61932ebc-c00d-5149-aa41-a82009d94e3d" {
		t.Errorf("objectID of alice-1: %s", got)
	}
}
