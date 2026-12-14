package internal

import "testing"

func TestProviderInternalValidate(t *testing.T) {
	p := Provider()
	if err := p.InternalValidate(); err != nil {
		t.Fatalf("Provider().InternalValidate() failed: %v", err)
	}
	if len(p.ResourcesMap) < 32 {
		t.Fatalf("expected at least 32 resources, got %d", len(p.ResourcesMap))
	}
	if len(p.DataSourcesMap) != 14 {
		t.Fatalf("expected 14 data sources, got %d", len(p.DataSourcesMap))
	}
}
