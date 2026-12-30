package wg

import (
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/domain"
)

func validClientConfigInput() ClientConfigInput {
	return ClientConfigInput{
		Spec: clientSpec(),
		Client: domain.WGClient{Name: "laptop", Address: "10.80.0.2/32", PublicKey: testClientPubA,
			PrivateKey: "Y2xpZW50LXByaXZhdGU=", PresharedKey: "cHNr"},
		ServerPublicKey: "c2VydmVyLXB1YmxpYw==",
		Endpoint:        "203.0.113.1:443",
	}
}

// Whatever let a value through upstream, a config must never gain a line from it.
func TestRenderClientConfigRefusesControlCharacters(t *testing.T) {
	if _, err := RenderClientConfig(validClientConfigInput()); err != nil {
		t.Fatalf("the clean input must render: %v", err)
	}
	for field, set := range map[string]func(*ClientConfigInput, string){
		"private key":       func(in *ClientConfigInput, v string) { in.Client.PrivateKey += v },
		"preshared key":     func(in *ClientConfigInput, v string) { in.Client.PresharedKey += v },
		"address":           func(in *ClientConfigInput, v string) { in.Client.Address += v },
		"dns":               func(in *ClientConfigInput, v string) { in.Spec.DNS = []string{"10.80.0.1", "192.0.2.5" + v} },
		"allowed ips":       func(in *ClientConfigInput, v string) { in.Spec.AllowedIPs = []string{"0.0.0.0/0" + v} },
		"server public key": func(in *ClientConfigInput, v string) { in.ServerPublicKey += v },
		"endpoint":          func(in *ClientConfigInput, v string) { in.Endpoint += v },
		"awg 3 key":         func(in *ClientConfigInput, v string) { in.Spec.AWG.Shared.HeaderProtectionKey = "a" + v },
	} {
		for _, bad := range []string{"\nPostUp = touch /tmp/x", "\r", "\x00", "\x1b", "\x7f", "\u0085"} {
			in := validClientConfigInput()
			set(&in, bad)
			got, err := RenderClientConfig(in)
			if err == nil {
				t.Errorf("%s with %q rendered:\n%s", field, bad, got)
			} else if strings.ContainsAny(err.Error(), "\n\r\x00\x1b") {
				t.Errorf("%s with %q: the error echoes it raw: %q", field, bad, err)
			}
		}
	}
}

func TestRenderClientInterfaceRefusesControlCharacters(t *testing.T) {
	for field, set := range map[string]func(*ClientInterfaceInput, string){
		"private key":    func(in *ClientInterfaceInput, v string) { in.PrivateKey += v },
		"server address": func(in *ClientInterfaceInput, v string) { in.Spec.ServerAddress = "fe80::1%x" + v },
		"signature":      func(in *ClientInterfaceInput, v string) { in.Spec.AWG.Local.I1 += v },
		"client name":    func(in *ClientInterfaceInput, v string) { in.Spec.Clients[0].Name += v },
		"client key":     func(in *ClientInterfaceInput, v string) { in.Spec.Clients[0].PublicKey += v },
		"client psk":     func(in *ClientInterfaceInput, v string) { in.Spec.Clients[0].PresharedKey += v },
		"client address": func(in *ClientInterfaceInput, v string) { in.Spec.Clients[0].Address += v },
	} {
		in := ClientInterfaceInput{Spec: clientSpec(), PrivateKey: "k"}
		set(&in, "\nPostUp = touch /tmp/x")
		if got, err := RenderClientInterface(in); err == nil {
			t.Errorf("%s with a line break rendered:\n%s", field, got)
		}
	}
}
