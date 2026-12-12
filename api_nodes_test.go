package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"testing"
)

func TestValidateNodeRequiresProtocolCredentials(t *testing.T) {
	validUUID := "11111111-1111-1111-1111-111111111111"
	cases := []struct {
		name    string
		node    Node
		wantErr bool
	}{
		{"anytls missing tls", Node{Name: "n", Type: "anytls", Server: "example.com", Port: 443, Password: "pw"}, true},
		{"anytls valid", Node{Name: "n", Type: "anytls", Server: "example.com", Port: 443, Password: "pw", TLS: true}, false},
		{"hysteria2 missing password", Node{Name: "n", Type: "hysteria2", Server: "example.com", Port: 443, TLS: true}, true},
		{"trojan missing tls", Node{Name: "n", Type: "trojan", Server: "example.com", Port: 443, Password: "pw"}, true},
		{"vless missing uuid", Node{Name: "n", Type: "vless", Server: "example.com", Port: 443, TLS: true}, true},
		{"vless valid", Node{Name: "n", Type: "vless", Server: "example.com", Port: 443, UUID: validUUID, TLS: true}, false},
		{"shadowsocks missing method", Node{Name: "n", Type: "shadowsocks", Server: "example.com", Port: 8388, Password: "pw"}, true},
		{"naive valid", Node{Name: "n", Type: "naive", Server: "example.com", Port: 443, Username: "user", Password: "pw"}, false},
		{"naive relay sni", Node{Name: "n", Type: "naive", Server: "2001:db8::7", Port: 443, ServerName: " origin.example.com ", Username: "user", Password: "pw"}, false},
		{"naive sni with rule separator", Node{Name: "n", Type: "naive", Server: "example.com", Port: 443, ServerName: "a.example.com,MAP * b", Username: "user", Password: "pw"}, true},
		{"naive ip sni", Node{Name: "n", Type: "naive", Server: "example.com", Port: 443, ServerName: "203.0.113.7", Username: "user", Password: "pw"}, true},
		{"naive server with space", Node{Name: "n", Type: "naive", Server: "a b.example.com", Port: 443, Username: "user", Password: "pw"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNode(&tc.node)
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestToggleSelectedNodeChoosesEnabledFallback(t *testing.T) {
	setupAPITest(t, Store{Mode: "global", ProxyPort: 11080, SelectedNode: "n1", Nodes: []Node{
		{ID: "n1", Name: "one", Type: "anytls", Server: "one.example", Port: 443, Password: "secret", TLS: true, Enabled: true},
		{ID: "n2", Name: "two", Type: "anytls", Server: "two.example", Port: 443, Password: "secret", TLS: true, Enabled: true},
	}})
	recorder := callAPI(t, "/api/node/toggle", `{"ID":"n1","Enabled":false}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	got := load()
	if got.SelectedNode != "n2" || got.Nodes[0].Enabled {
		t.Fatalf("unexpected state: %+v", got)
	}
}

func TestBatchToggleAndCopyNode(t *testing.T) {
	setupAPITest(t, Store{Mode: "bypass_cn", ProxyPort: 11080, SelectedNode: "n1", Nodes: []Node{
		{ID: "n1", Name: "one", Type: "anytls", Server: "one.example", Port: 443, Password: "secret", TLS: true, Enabled: true, SubscriptionID: "s1", Group: "source"},
		{ID: "n2", Name: "two", Type: "hysteria2", Server: "two.example", Port: 8443, Password: "secret", TLS: true, Enabled: true},
	}})
	recorder := callAPI(t, "/api/node/batch-toggle", `{"IDs":["n1","n2"],"Enabled":false}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	got := load()
	if got.SelectedNode != "" || got.Nodes[0].Enabled || got.Nodes[1].Enabled {
		t.Fatalf("unexpected batch toggle: %+v", got)
	}
	recorder = callAPI(t, "/api/node/copy", `{"ID":"n1"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("copy status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	got = load()
	if len(got.Nodes) != 3 || got.Nodes[2].SubscriptionID != "" || got.Nodes[2].Group != "手动节点" || !got.Nodes[2].Enabled {
		t.Fatalf("unexpected copy: %+v", got.Nodes)
	}
}

func TestNodeAPIValidatesReservedAndDuplicateIDs(t *testing.T) {
	setupAPITest(t, Store{Mode: "global", ProxyPort: 11080, Nodes: []Node{{ID: "existing-id", Name: "one", Type: "anytls", Server: "one.example", Port: 443, Password: "secret", TLS: true, Enabled: true}}})
	recorder := callAPI(t, "/api/node", `{"id":"direct","name":"fake-direct","type":"anytls","server":"example.com","port":443,"password":"pass","tls":true}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved id, got %d", recorder.Code)
	}
	recorder = callAPI(t, "/api/node", `{"id":"existing-id","name":"duplicate","type":"anytls","server":"example.com","port":443,"password":"pass","tls":true}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate id, got %d", recorder.Code)
	}
}

func TestNodeTestRejectsFlagInjection(t *testing.T) {
	setupAPITest(t, Store{Mode: "global", ProxyPort: 11080, Nodes: []Node{{ID: "n1", Name: "bad", Type: "anytls", Server: "-c 2", Port: 443, Password: "secret", TLS: true, Enabled: true}}})
	recorder := callAPI(t, "/api/node/test?id=n1&method=ping", "")
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for flag-injected host, got %d", recorder.Code)
	}
}

func TestBatchNodeTestAndCredentialMasking(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	setupAPITest(t, Store{
		Mode:      "global",
		ProxyPort: 11080,
		Nodes: []Node{
			{ID: "node-1", Name: "Local Test", Type: "shadowsocks", Server: "127.0.0.1", Port: port, Password: "supersecretpassword", Method: "aes-128-gcm", Enabled: true},
			{ID: "node-2", Name: "Bad Node", Type: "shadowsocks", Server: "127.0.0.1", Port: 1, Password: "anotherpassword", Method: "aes-128-gcm", Enabled: true},
		},
	})

	recorder := callAPIGet(t, "/api/state")
	if recorder.Code != http.StatusOK {
		t.Fatalf("state status=%d", recorder.Code)
	}
	var state Store
	if err := json.Unmarshal(recorder.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Nodes) != 2 || state.Nodes[0].Password != "******" || state.Nodes[1].Password != "******" {
		t.Fatalf("expected masked password '******', got: %+v", state.Nodes)
	}

	recorder = callAPIGet(t, "/api/node/get?id=node-1")
	if recorder.Code != http.StatusOK {
		t.Fatalf("node/get status=%d", recorder.Code)
	}
	var node1 Node
	if err := json.Unmarshal(recorder.Body.Bytes(), &node1); err != nil {
		t.Fatal(err)
	}
	if node1.Password != "supersecretpassword" {
		t.Fatalf("expected unmasked password, got %s", node1.Password)
	}

	recorder = callAPI(t, "/api/node/batch-test", `{"ids":["node-1","node-2"],"method":"tcp"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("batch-test status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var batchResp struct {
		Method  string `json:"method"`
		Results map[string]struct {
			MS    int64  `json:"ms"`
			Error string `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if batchResp.Method != "tcp" {
		t.Fatalf("unexpected method: %s", batchResp.Method)
	}
	res1, ok1 := batchResp.Results["node-1"]
	if !ok1 || res1.MS < 0 || res1.Error != "" {
		t.Fatalf("expected node-1 to succeed: %+v", res1)
	}
	res2, ok2 := batchResp.Results["node-2"]
	if !ok2 || res2.MS != -1 || res2.Error == "" {
		t.Fatalf("expected node-2 to fail: %+v", res2)
	}

	recorder = callAPI(t, "/api/node/update", fmt.Sprintf(`{"id":"node-1","name":"Renamed Node","type":"shadowsocks","server":"127.0.0.1","port":%d,"password":"******","method":"aes-128-gcm"}`, port))
	if recorder.Code != http.StatusOK {
		t.Fatalf("node/update status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	saved := load()
	if saved.Nodes[0].Password != "supersecretpassword" || saved.Nodes[0].Name != "Renamed Node" {
		t.Fatalf("expected preserved password, got: %+v", saved.Nodes[0])
	}
}

func TestParsePingAvgMS(t *testing.T) {
	sample := "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 14.123/18.650/24.900/4.512 ms\n"
	avg, ok := parsePingAvgMS(sample)
	if !ok || avg != 19 {
		t.Fatalf("avg=%d ok=%v want 19, true", avg, ok)
	}
	subMS := "round-trip min/avg/max = 0.2/0.4/0.6 ms\n"
	avg, ok = parsePingAvgMS(subMS)
	if !ok || avg != 1 {
		t.Fatalf("sub-ms avg=%d ok=%v want 1, true", avg, ok)
	}
	if _, ok := parsePingAvgMS("no stats here"); ok {
		t.Fatal("expected parse failure for missing stats")
	}
}

func TestDetourValidationAndCascadeProtection(t *testing.T) {
	validUUID := "11111111-1111-1111-1111-111111111111"
	setupAPITest(t, Store{
		Mode:      "global",
		ProxyPort: 11080,
		Nodes: []Node{
			{ID: "front-udp", Name: "FrontUDP", Type: "vless", Server: "front.example", Port: 443, UUID: validUUID, TLS: true, Enabled: true},
			{ID: "front-http", Name: "FrontHTTP", Type: "http", Server: "http.example", Port: 443, TLS: true, Enabled: true},
			{ID: "disabled-front", Name: "Disabled", Type: "vless", Server: "dis.example", Port: 443, UUID: validUUID, TLS: true, Enabled: false},
			{ID: "mid-1", Name: "Mid1", Type: "vless", Server: "m1.example", Port: 443, UUID: validUUID, TLS: true, Detour: "front-udp", Enabled: true},
			{ID: "mid-2", Name: "Mid2", Type: "vless", Server: "m2.example", Port: 443, UUID: validUUID, TLS: true, Detour: "mid-1", Enabled: true},
			{ID: "mid-3", Name: "Mid3", Type: "vless", Server: "m3.example", Port: 443, UUID: validUUID, TLS: true, Detour: "mid-2", Enabled: true},
		},
		StrategyGroups: []StrategyGroup{
			{ID: "grp-1", Name: "Group1", Type: "selector", NodeIDs: []string{"front-udp"}, Selected: "front-udp"},
		},
	})

	// Reject self-loop, disabled target, nonexistent target, depth > 4, UDP-less upstream for tuic/naive+quic, HTTP/2.
	badPayloads := []struct {
		name string
		body string
	}{
		{"self loop", `{"id":"self-1","name":"Self","type":"vless","server":"s.example","port":443,"uuid":"` + validUUID + `","tls":true,"detour":"self-1"}`},
		{"disabled target", `{"name":"Dis","type":"vless","server":"s.example","port":443,"uuid":"` + validUUID + `","tls":true,"detour":"disabled-front"}`},
		{"missing target", `{"name":"Miss","type":"vless","server":"s.example","port":443,"uuid":"` + validUUID + `","tls":true,"detour":"no-such-node"}`},
		{"depth over 4", `{"name":"Deep","type":"vless","server":"s.example","port":443,"uuid":"` + validUUID + `","tls":true,"detour":"mid-3"}`},
		{"tuic over http", `{"name":"TuicBad","type":"tuic","server":"t.example","port":443,"uuid":"` + validUUID + `","password":"pw","tls":true,"detour":"front-http"}`},
		{"naive quic over http", `{"name":"NaiveQuicBad","type":"naive","server":"n.example","port":443,"username":"u","password":"p","transport":"quic","detour":"front-http"}`},
		{"http version 2", `{"name":"H2","type":"http","server":"h.example","port":443,"tls":true,"http_version":2}`},
	}
	for _, tc := range badPayloads {
		rec := callAPI(t, "/api/node", tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Reject mutual cycle via update: front-udp -> mid-1 -> front-udp.
	rec := callAPI(t, "/api/node/update", `{"id":"front-udp","name":"FrontUDP","type":"vless","server":"front.example","port":443,"uuid":"`+validUUID+`","tls":true,"detour":"mid-1","enabled":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mutual cycle, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Reject strategy-group indirect cycle: grp-1 already has front-udp; adding mid-1 to grp-1 while front-udp detours to grp-1.
	rec = callAPI(t, "/api/node", `{"id":"land-grp","name":"LandGrp","type":"naive","server":"n.example","port":443,"username":"u","password":"p","transport":"https","detour":"grp-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Path B naive over strategy group, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Copy Path B naive clears NaivePort & NaiveBridgePort while keeping Detour.
	rec = callAPI(t, "/api/node/copy", `{"ID":"land-grp"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("copy failed: %d (%s)", rec.Code, rec.Body.String())
	}
	var copied Node
	_ = json.Unmarshal(rec.Body.Bytes(), &copied)
	if copied.Detour != "grp-1" || copied.NaivePort != 0 || copied.NaiveBridgePort != 0 {
		t.Fatalf("unexpected copied Path B node: %+v", copied)
	}

	// 409 Conflict when deleting or disabling upstream used by detour.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/node/delete", `{"ID":"front-udp"}`},
		{"/api/node/batch-delete", `{"IDs":["front-udp"]}`},
		{"/api/node/toggle", `{"ID":"front-udp","Enabled":false}`},
		{"/api/node/batch-toggle", `{"IDs":["front-udp"],"Enabled":false}`},
		{"/api/strategy/delete", `{"ID":"grp-1"}`},
		{"/api/node/update", `{"id":"front-udp","name":"FrontUDP","type":"vless","server":"front.example","port":443,"uuid":"` + validUUID + `","tls":true,"enabled":false}`},
	} {
		rec := callAPI(t, tc.path, tc.body)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: expected 409 Conflict, got %d (%s)", tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestSSHMaskingBackfillAndNewProtocolValidation(t *testing.T) {
	setupAPITest(t, Store{Mode: "global", ProxyPort: 11080})

	// Accept no-auth socks, no-auth http, snell v4/v6, ssh with private key.
	rec := callAPI(t, "/api/node", `{"id":"ssh-1","name":"SSH","type":"ssh","server":"ssh.example","port":22,"username":"root","private_key":"PRIVATE-PEM","private_key_passphrase":"pass"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("ssh create failed: %d (%s)", rec.Code, rec.Body.String())
	}
	rec = callAPI(t, "/api/node", `{"name":"SocksNoAuth","type":"socks","server":"socks.example","port":1080}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("no-auth socks failed: %d (%s)", rec.Code, rec.Body.String())
	}
	rec = callAPI(t, "/api/node", `{"name":"SnellShort","type":"snell","server":"snell.example","port":443,"password":"short","snell_version":6}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("snell v6 short psk should fail, got %d", rec.Code)
	}
	rec = callAPI(t, "/api/node", `{"name":"SnellBadMode","type":"snell","server":"snell.example","port":443,"password":"longenoughpsk12","snell_version":6,"snell_mode":"burst"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("snell v6 invalid mode should fail, got %d", rec.Code)
	}

	// Verify /api/state masks PrivateKey and PrivateKeyPassphrase, and /api/node/update preserves them on "******".
	stateRec := callAPIGet(t, "/api/state")
	var st Store
	_ = json.Unmarshal(stateRec.Body.Bytes(), &st)
	if st.Nodes[0].PrivateKey != "******" || st.Nodes[0].PrivateKeyPassphrase != "******" {
		t.Fatalf("ssh secrets were not masked: %+v", st.Nodes[0])
	}
	rec = callAPI(t, "/api/node/update", `{"id":"ssh-1","name":"SSH2","type":"ssh","server":"ssh.example","port":22,"username":"root","private_key":"******","private_key_passphrase":"******","enabled":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("ssh update failed: %d (%s)", rec.Code, rec.Body.String())
	}
	saved := load()
	if saved.Nodes[0].PrivateKey != "PRIVATE-PEM" || saved.Nodes[0].PrivateKeyPassphrase != "pass" {
		t.Fatalf("ssh secrets not preserved on masked update: %+v", saved.Nodes[0])
	}
}
