package config

import "testing"

func TestEnvOnlyConfig(t *testing.T) {
	t.Setenv("FERRET_PUBLIC_URL", "https://ferret.example.com")
	t.Setenv("FERRET_MASTER_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	t.Setenv("FERRET_TRUSTED_PROXIES", "172.18.0.0/16, 192.0.2.10")
	t.Setenv("FERRET_EGRESS_IPS", "198.51.100.20")
	t.Setenv("FERRET_OIDC_ISSUER", "https://idp.example.com")
	t.Setenv("FERRET_OIDC_CLIENT_ID", "ferret")
	t.Setenv("FERRET_OIDC_ROLE_MAP", "ferret-admins=admin, ferret-auditors=auditor")
	t.Setenv("FERRET_OIDC_ASSUME_FRESH_REAUTH", "true")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.MasterKeyEnv != "FERRET_MASTER_KEY" || len(c.Listen.TrustedProxies) != 2 || c.EgressIPs[0] != "198.51.100.20" {
		t.Fatalf("env not applied: %+v", c)
	}
	if len(c.OIDC) != 1 || c.OIDC[0].ID != "sso" || c.OIDC[0].RoleMap["ferret-auditors"] != "auditor" || !c.OIDC[0].AssumeFreshReauth || c.OIDC[0].GroupsClaim != "groups" {
		t.Fatalf("oidc from env: %+v", c.OIDC)
	}
}
