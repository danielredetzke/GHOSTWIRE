package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testDynToken = "abcdefghijklmnopqrstuvwxyz012345"

func TestDynDNSValidate(t *testing.T) {
	no := false
	for _, tc := range []struct {
		name string
		c    DynDNSConfig
		ok   bool
	}{
		{"empty and off", DynDNSConfig{}, true},
		{"complete", DynDNSConfig{Enabled: true, Domain: "home.ipv64.de", Token: testDynToken}, true},
		{"saved but off", DynDNSConfig{Domain: "home.ipv64.de", Token: testDynToken}, true},
		{"on without token", DynDNSConfig{Enabled: true, Domain: "home.ipv64.de"}, false},
		{"on without domain", DynDNSConfig{Enabled: true, Token: testDynToken}, false},
		{"no family", DynDNSConfig{Enabled: true, Domain: "home.ipv64.de", Token: testDynToken, IPv4: &no, IPv6: &no}, false},
		{"one family", DynDNSConfig{Enabled: true, Domain: "home.ipv64.de", Token: testDynToken, IPv6: &no}, true},
		{"IP as domain", DynDNSConfig{Domain: "203.0.113.10"}, false},
		{"URL as domain", DynDNSConfig{Domain: "https://home.ipv64.de"}, false},
		{"upper case", DynDNSConfig{Domain: "Home.ipv64.de"}, false},
		{"token with other characters", DynDNSConfig{Token: "abc def&domain=x"}, false},
		{"short token", DynDNSConfig{Token: "abc"}, false},
	} {
		if err := tc.c.validate(); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok = %v", tc.name, err, tc.ok)
		}
	}
}

func TestSendIPv64(t *testing.T) {
	var status int
	var body string
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	old := ipv64UpdateURL
	ipv64UpdateURL = srv.URL + "/nic/update"
	defer func() { ipv64UpdateURL = old }()

	c := DynDNSConfig{Enabled: true, Domain: "home.ipv64.de", Token: testDynToken}
	v4, v6 := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::10")

	status, body = 200, `{"info":"good","status":"success","ip":{"ipv4":"203.0.113.10"}}`
	if err := sendIPv64(context.Background(), c, v4, v6); err != nil {
		t.Fatal(err)
	}
	q := got.URL.Query()
	if got.URL.Path != "/nic/update" || q.Get("domain") != "home.ipv64.de" || q.Get("ip") != "203.0.113.10" || q.Get("ip6") != "2001:db8::10" {
		t.Errorf("request = %s", got.URL)
	}
	if strings.Contains(got.URL.String(), testDynToken) {
		t.Error("the token is in the URL")
	}
	if got.Header.Get("Authorization") != "Bearer "+testDynToken {
		t.Errorf("Authorization = %q", got.Header.Get("Authorization"))
	}
	if !strings.HasPrefix(got.Header.Get("User-Agent"), appName+"/") {
		t.Errorf("User-Agent = %q", got.Header.Get("User-Agent"))
	}

	// One family only: the other record is not mentioned.
	if err := sendIPv64(context.Background(), c, v4, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if q := got.URL.Query(); q.Has("ip6") || q.Get("ip") != "203.0.113.10" {
		t.Errorf("IPv4 only: request = %s", got.URL)
	}
	if err := sendIPv64(context.Background(), c, netip.Addr{}, v6); err != nil {
		t.Fatal(err)
	}
	if q := got.URL.Query(); q.Has("ip") || q.Get("ip6") != "2001:db8::10" {
		t.Errorf("IPv6 only: request = %s", got.URL)
	}

	status, body = 200, `{"info":"nochg","status":"success"}`
	if err := sendIPv64(context.Background(), c, v4, v6); err != nil {
		t.Errorf("nochg: %v", err)
	}

	for _, tc := range []struct {
		status int
		body   string
		code   string
		text   string
	}{
		{401, `{"info":"badauth","status":"401 Unauthorized"}`, "badauth", "refused the update token"},
		{404, `{"info":"nohost","status":"404 Not Found"}`, "nohost", "does not know home.ipv64.de"},
		{429, `{"info":"Update Cooldown - 10sec","status":"429"}`, "cooldown", "slow down"},
		{429, `{"info":"Updateintervall overcommited","status":"429"}`, "quota", "no more updates today"},
		{400, `{"info":"No correct IP transmitted","status":"400 Bad Request"}`, "failed", "HTTP 400, No correct IP transmitted."},
		{409, `{"info":"CNAME is set.","status":"409 Conflict"}`, "failed", "HTTP 409, CNAME is set."},
		{502, `<html>Bad Gateway</html>`, "failed", "HTTP 502."},
		{200, `{"info":"","ipv6prefix":"format error"}`, "failed", "HTTP 200."},
		{200, `not json`, "failed", "HTTP 200."},
	} {
		status, body = tc.status, tc.body
		err := sendIPv64(context.Background(), c, v4, v6)
		var de *dyndnsError
		if !errors.As(err, &de) || de.code != tc.code || !strings.Contains(de.msg, tc.text) {
			t.Errorf("HTTP %d %s: err = %v", tc.status, tc.body, err)
		}
		if err != nil && strings.Contains(err.Error(), testDynToken) {
			t.Errorf("HTTP %d: the token is in the error", tc.status)
		}
	}

	// A connection error names neither the URL nor the token.
	srv.Close()
	err := sendIPv64(context.Background(), c, v4, v6)
	if err == nil {
		t.Fatal("no error from a closed server")
	}
	if s := plainErr(err); strings.Contains(s, "nic/update") || strings.Contains(s, testDynToken) {
		t.Errorf("plainErr = %q", s)
	}
}

func TestPlainErr(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://ipv64.net/nic/update?key=secret", Err: errors.New("connection refused")}
	if got := plainErr(err); got != "connection refused" {
		t.Errorf("plainErr = %q", got)
	}
	if got := plainErr(errors.New("plain")); got != "plain" {
		t.Errorf("plainErr = %q", got)
	}
}

func TestLookupPublicIPv4(t *testing.T) {
	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the lookup sent a token")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	old := ipv64LookupURL
	ipv64LookupURL = srv.URL
	defer func() { ipv64LookupURL = old }()

	status, body = 200, `{"data":{"ip":"198.51.100.24","family":"ipv4"}}`
	ip, err := lookupPublicIPv4(context.Background())
	if err != nil || ip.String() != "198.51.100.24" {
		t.Fatalf("ip = %v, err = %v", ip, err)
	}
	for _, bad := range []struct {
		status int
		body   string
	}{
		{200, `{"data":{"ip":"192.168.1.20","family":"ipv4"}}`}, // private
		{200, `{"data":{"ip":"2001:db8::1","family":"ipv6"}}`},  // wrong family
		{200, `{"data":{"ip":"127.0.0.1"}}`},
		{200, `{"data":{}}`},
		{200, `<html>`},
		{503, `{"data":{"ip":"198.51.100.24"}}`},
	} {
		status, body = bad.status, bad.body
		if ip, err := lookupPublicIPv4(context.Background()); err == nil {
			t.Errorf("HTTP %d %s: accepted as %v", bad.status, bad.body, ip)
		}
	}
}

// dynFake is a DynDNS with a fake clock, lookup and provider.
type dynFake struct {
	*DynDNS
	v4      netip.Addr
	v4err   error
	v6      netip.Addr
	sendErr error
	sent    []string // "v4 v6" of every update that was sent
	changes []string
	soon    int // quick retries asked for after a cooldown
	clock   time.Time
}

func newDynFake(c DynDNSConfig) *dynFake {
	f := &dynFake{v4: netip.MustParseAddr("203.0.113.10"), clock: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	f.DynDNS = newDynDNS(c, func() (netip.Addr, bool) { return f.v6, f.v6.IsValid() })
	f.lookup4 = func(context.Context) (netip.Addr, error) { return f.v4, f.v4err }
	f.send = func(_ context.Context, _ DynDNSConfig, v4, v6 netip.Addr) error {
		f.sent = append(f.sent, v4.String()+" "+v6.String())
		return f.sendErr
	}
	f.now = func() time.Time { return f.clock }
	f.DynDNS.soon = func() { f.soon++ }
	f.changed = func(_, family string, from, to netip.Addr) {
		f.changes = append(f.changes, family+" "+from.String()+" "+to.String())
	}
	return f
}

// tick is one round of the loop, five minutes later.
func (f *dynFake) tick() {
	f.clock = f.clock.Add(dyndnsCheckFreq)
	f.Check(context.Background(), false)
}

func (f *dynFake) status() DynDNSStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st
}

var dynOn = DynDNSConfig{Enabled: true, Domain: "home.ipv64.de", Token: testDynToken}

func TestDynDNSOnlyChangesAreSent(t *testing.T) {
	f := newDynFake(dynOn)
	f.v6 = netip.MustParseAddr("2001:db8::10")
	f.tick()
	if len(f.sent) != 1 || f.sent[0] != "203.0.113.10 2001:db8::10" {
		t.Fatalf("first check sent %v", f.sent)
	}
	st := f.status()
	if st.Error != "" || st.LastOK == nil || st.V4.Addr != "203.0.113.10" || st.V6.Addr != "2001:db8::10" {
		t.Fatalf("status = %+v", st)
	}
	if st.V4.Prev != "" || st.V4.Changed != nil || len(f.changes) != 0 {
		t.Error("the first update after a start counts as a change")
	}

	// An hour without a change: nothing is sent.
	for range 12 {
		f.tick()
	}
	if len(f.sent) != 1 {
		t.Fatalf("unchanged addresses were sent: %v", f.sent)
	}
	if st := f.status(); !st.LastOK.Equal(f.clock) || !st.Checked.Equal(f.clock) {
		t.Errorf("lastOk %v, checked %v, want %v", st.LastOK, st.Checked, f.clock)
	}

	// IPv4 changes.
	f.v4 = netip.MustParseAddr("198.51.100.24")
	f.tick()
	if len(f.sent) != 2 || f.sent[1] != "198.51.100.24 2001:db8::10" {
		t.Fatalf("after the change: sent %v", f.sent)
	}
	st = f.status()
	if st.V4.Addr != "198.51.100.24" || st.V4.Prev != "203.0.113.10" || st.V4.Changed == nil || !st.V4.Changed.Equal(f.clock) {
		t.Errorf("v4 = %+v", st.V4)
	}
	if st.V6.Prev != "" {
		t.Errorf("v6 = %+v", st.V6)
	}
	if len(f.changes) != 1 || f.changes[0] != "IPv4 203.0.113.10 198.51.100.24" {
		t.Errorf("changes = %v", f.changes)
	}

	// IPv6 changes.
	f.v6 = netip.MustParseAddr("2001:db8::20")
	f.tick()
	if len(f.sent) != 3 || len(f.changes) != 2 || f.changes[1] != "IPv6 2001:db8::10 2001:db8::20" {
		t.Fatalf("sent %v, changes %v", f.sent, f.changes)
	}

	// The IPv6 address disappears: nothing to send, and it is not sent
	// over and over.
	f.v6 = netip.Addr{}
	f.tick()
	f.tick()
	if len(f.sent) != 3 {
		t.Fatalf("a missing IPv6 address caused updates: %v", f.sent)
	}
	if st := f.status(); st.V6 != nil || st.Error != "" {
		t.Errorf("status = %+v", st)
	}
	// It comes back with the address ipv64.net already has.
	f.v6 = netip.MustParseAddr("2001:db8::20")
	f.tick()
	if len(f.sent) != 3 {
		t.Fatalf("a returning IPv6 address was sent again: %v", f.sent)
	}
}

func TestDynDNSDailyRefresh(t *testing.T) {
	f := newDynFake(dynOn)
	f.tick()
	for range 287 { // 23 h 55 min later
		f.tick()
	}
	if len(f.sent) != 1 {
		t.Fatalf("sent %d updates within a day", len(f.sent))
	}
	f.tick()
	if len(f.sent) != 2 {
		t.Fatalf("no refresh after a day: %d", len(f.sent))
	}
	if len(f.changes) != 0 {
		t.Errorf("the refresh counts as a change: %v", f.changes)
	}
	// 64 updates a day are allowed; a quiet day needs one.
	for range 288 * 3 {
		f.tick()
	}
	if len(f.sent) != 5 {
		t.Errorf("sent %d updates in four days", len(f.sent))
	}
}

func TestDynDNSFamilies(t *testing.T) {
	no := false
	c := dynOn
	c.IPv6 = &no
	f := newDynFake(c)
	f.v6 = netip.MustParseAddr("2001:db8::10")
	f.tick()
	if len(f.sent) != 1 || f.sent[0] != "203.0.113.10 invalid IP" {
		t.Fatalf("IPv4 only: sent %v", f.sent)
	}
	if st := f.status(); st.V6 != nil {
		t.Errorf("v6 = %+v", st.V6)
	}

	c = dynOn
	c.IPv4 = &no
	f = newDynFake(c)
	f.v4err = errors.New("must not be asked")
	f.v6 = netip.MustParseAddr("2001:db8::10")
	f.tick()
	if len(f.sent) != 1 || f.sent[0] != "invalid IP 2001:db8::10" {
		t.Fatalf("IPv6 only: sent %v", f.sent)
	}
	// IPv6 only, and the server has no IPv6 address.
	f = newDynFake(c)
	f.tick()
	if st := f.status(); len(f.sent) != 0 || st.Code != "lookup" || !strings.Contains(st.Error, "no public IPv6") {
		t.Errorf("sent %v, status %+v", f.sent, st)
	}
}

func TestDynDNSLookupFails(t *testing.T) {
	f := newDynFake(dynOn)
	f.tick()
	f.v4err = &url.Error{Op: "Get", URL: ipv64LookupURL, Err: errors.New("no route to host")}
	f.tick()
	st := f.status()
	if len(f.sent) != 1 || st.Code != "lookup" || st.Error != "Could not look up the public IPv4 address: no route to host." {
		t.Fatalf("sent %v, status %+v", f.sent, st)
	}
	if st.V4 == nil || st.V4.Addr != "203.0.113.10" {
		t.Errorf("the last known address is gone: %+v", st.V4)
	}
	if c, ok := f.HealthCheck(dynOn); !ok || c.OK {
		t.Errorf("health = %+v, %v", c, ok)
	}
	// Back again, same address: no update, error gone.
	f.v4err = nil
	f.tick()
	if st := f.status(); len(f.sent) != 1 || st.Error != "" || st.Code != "" {
		t.Errorf("sent %v, status %+v", f.sent, st)
	}
	if c, ok := f.HealthCheck(dynOn); !ok || !c.OK || c.Detail != "home.ipv64.de" {
		t.Errorf("health = %+v, %v", c, ok)
	}
}

func TestDynDNSRefusedTokenStops(t *testing.T) {
	for _, code := range []string{"badauth", "nohost"} {
		f := newDynFake(dynOn)
		f.sendErr = &dyndnsError{code, "refused"}
		f.tick()
		for range 50 {
			f.tick()
		}
		if len(f.sent) != 1 {
			t.Fatalf("%s: tried %d times; repeated failures lock the key at ipv64.net", code, len(f.sent))
		}
		if st := f.status(); st.Code != code || st.Error != "refused" || st.LastOK != nil {
			t.Errorf("%s: status = %+v", code, st)
		}
		// Update now tries again.
		f.Check(context.Background(), true)
		if len(f.sent) != 2 {
			t.Fatalf("%s: Update now did not try", code)
		}
		// Saving the settings again starts over, also with the same values.
		f.sendErr = nil
		f.Set(dynOn)
		f.tick()
		if len(f.sent) != 2 {
			t.Fatalf("%s: a reload with unchanged settings tried again", code)
		}
		f.Restart(dynOn)
		f.tick()
		if st := f.status(); len(f.sent) != 3 || st.Error != "" || st.LastOK == nil {
			t.Errorf("%s: after saving: sent %d, status %+v", code, len(f.sent), st)
		}
		f.tick()
		if len(f.sent) != 3 {
			t.Errorf("%s: sent again without a change", code)
		}
	}
}

func TestDynDNSDailyLimit(t *testing.T) {
	f := newDynFake(dynOn)
	f.tick()
	f.v4 = netip.MustParseAddr("198.51.100.24")
	f.sendErr = &dyndnsError{"quota", "limit"}
	f.tick() // refused
	if st := f.status(); len(f.sent) != 2 || st.Code != "quota" || st.V4.Addr != "198.51.100.24" || st.V4.Prev != "" {
		t.Fatalf("sent %v, status %+v, v4 %+v", f.sent, st, st.V4)
	}
	for range 11 { // 55 minutes
		f.tick()
	}
	if len(f.sent) != 2 {
		t.Fatalf("tried again within the hour: %d", len(f.sent))
	}
	if st := f.status(); st.Code != "quota" {
		t.Errorf("the error was dropped while waiting: %+v", st)
	}
	f.tick() // one hour
	if len(f.sent) != 3 {
		t.Fatalf("no new try after an hour: %d", len(f.sent))
	}
	f.sendErr = nil
	for range 12 {
		f.tick()
	}
	st := f.status()
	if len(f.sent) != 4 || st.Error != "" || st.V4.Prev != "203.0.113.10" {
		t.Errorf("sent %d, status %+v, v4 %+v", len(f.sent), st, st.V4)
	}
	if len(f.changes) != 1 {
		t.Errorf("changes = %v", f.changes)
	}
}

func TestDynDNSTemporaryFailureRetries(t *testing.T) {
	for _, err := range []error{&dyndnsError{"cooldown", "slow down"}, &dyndnsError{"failed", "HTTP 502"}, errors.New("timeout")} {
		f := newDynFake(dynOn)
		f.sendErr = err
		f.tick()
		f.tick()
		if len(f.sent) != 2 {
			t.Fatalf("%v: no retry on the next round", err)
		}
		if st := f.status(); st.Error == "" || st.Code == "" {
			t.Errorf("%v: status = %+v", err, st)
		}
		// After a cooldown one quick retry is asked for, not one per round.
		if want := map[string]int{"cooldown": 1}[f.status().Code]; f.soon != want {
			t.Errorf("%v: %d quick retries, want %d", err, f.soon, want)
		}
		f.sendErr = nil
		f.tick()
		f.tick()
		if st := f.status(); len(f.sent) != 3 || st.Error != "" {
			t.Errorf("%v: sent %d, status %+v", err, len(f.sent), st)
		}
	}
}

func TestDynDNSOffAndSettings(t *testing.T) {
	f := newDynFake(DynDNSConfig{Domain: "home.ipv64.de", Token: testDynToken})
	f.tick()
	f.Check(context.Background(), true)
	if len(f.sent) != 0 || f.status().Checked != nil {
		t.Fatal("it ran while switched off")
	}
	if v := f.View(f.cfg); v.Status != nil || !v.HasToken || v.Domain != "home.ipv64.de" || !v.IPv4 || !v.IPv6 {
		t.Errorf("view = %+v", v)
	}
	if _, ok := f.HealthCheck(f.cfg); ok {
		t.Error("health check while off")
	}

	f.Set(dynOn)
	select {
	case <-f.kick:
	default:
		t.Error("switching on did not wake the loop")
	}
	f.tick()
	if len(f.sent) != 1 {
		t.Fatalf("sent %v", f.sent)
	}
	// Another host name: sent at once, and not reported as an IP change.
	c := dynOn
	c.Domain = "other.ipv64.de"
	f.Set(c)
	f.tick()
	if len(f.sent) != 2 || len(f.changes) != 0 {
		t.Fatalf("sent %v, changes %v", f.sent, f.changes)
	}
	// Off: the status is gone.
	c.Enabled = false
	f.Set(c)
	f.tick()
	if len(f.sent) != 2 || f.status().Checked != nil || f.View(c).Status != nil {
		t.Error("still running after switching off")
	}

	// A nil DynDNS (tests, restore) does nothing.
	var none *DynDNS
	none.Set(dynOn)
	none.Restart(dynOn)
	none.Check(context.Background(), true)
	if v := none.View(dynOn); v.Status != nil || !v.Enabled {
		t.Errorf("nil view = %+v", v)
	}
}

func TestDynDNSAPI(t *testing.T) {
	app, call := signedInApp(t)
	f := newDynFake(DynDNSConfig{})
	f.v6 = netip.MustParseAddr("2001:db8::10")
	app.dyndns = f.DynDNS

	v := call("GET", "/dyndns", nil, 200)
	if v["enabled"] != false || v["hasToken"] != false || v["status"] != nil || v["ipv4"] != true || v["ipv6"] != true || v["provider"] != "ipv64" {
		t.Fatalf("default = %v", v)
	}
	call("POST", "/dyndns/update", nil, 400)

	// Switching on needs a host name and a token.
	if v := call("PATCH", "/dyndns", map[string]any{"enabled": true}, 400); !strings.Contains(v["error"].(string), "host name and the Domain Update Token") {
		t.Errorf("error = %v", v["error"])
	}
	call("PATCH", "/dyndns", map[string]any{"domain": "not a name"}, 400)
	call("PATCH", "/dyndns", map[string]any{"domain": "203.0.113.10"}, 400)
	call("PATCH", "/dyndns", map[string]any{"token": "short"}, 400)
	if c := app.store.Get().DynDNS; c.Domain != "" || c.Token != "" || c.Enabled {
		t.Fatalf("a refused change was saved: %+v", c)
	}

	// Saved while off: nothing is sent.
	v = call("PATCH", "/dyndns", map[string]any{"domain": " Home.IPv64.de ", "token": " " + testDynToken + " "}, 200)
	if v["domain"] != "home.ipv64.de" || v["hasToken"] != true || v["enabled"] != false || v["status"] != nil || len(f.sent) != 0 {
		t.Fatalf("saved = %v, sent %v", v, f.sent)
	}
	if _, ok := v["token"]; ok {
		t.Error("the answer contains the token")
	}

	// On: the answer already has the result of the first update.
	v = call("PATCH", "/dyndns", map[string]any{"enabled": true}, 200)
	st, _ := v["status"].(map[string]any)
	if v["enabled"] != true || st == nil || st["lastOk"] == nil || st["v4"].(map[string]any)["addr"] != "203.0.113.10" || st["v6"].(map[string]any)["addr"] != "2001:db8::10" {
		t.Fatalf("switched on = %v", v)
	}
	if len(f.sent) != 1 {
		t.Fatalf("sent %v", f.sent)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), testDynToken) {
		t.Error("the answer contains the token")
	}
	if b, _ := json.Marshal(call("GET", "/dyndns", nil, 200)); strings.Contains(string(b), testDynToken) {
		t.Error("GET returns the token")
	}

	// The token is in config.json and in the backup, and survives a save
	// that leaves it out.
	v = call("PATCH", "/dyndns", map[string]any{"domain": "home.ipv64.de", "ipv6": false, "token": ""}, 200)
	if v["ipv6"] != false || v["hasToken"] != true || len(f.sent) != 2 || f.sent[1] != "203.0.113.10 invalid IP" {
		t.Fatalf("after IPv6 off = %v, sent %v", v, f.sent)
	}
	if c := app.store.Get().DynDNS; c.Token != testDynToken {
		t.Fatalf("token = %q", c.Token)
	}
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(app.logPath), "config.json"))
	if !strings.Contains(string(raw), testDynToken) {
		t.Error("the token is not in config.json")
	}
	if b, _ := json.Marshal(call("GET", "/backup", nil, 200)); !strings.Contains(string(b), testDynToken) {
		t.Error("the token is not in the backup")
	}
	call("PATCH", "/dyndns", map[string]any{"ipv4": false}, 400) // no family left
	if !app.store.Get().DynDNS.v4() {
		t.Error("a refused change was saved")
	}

	// A save without a change sends nothing.
	call("PATCH", "/dyndns", map[string]any{"domain": "home.ipv64.de", "ipv4": true, "ipv6": false}, 200)
	if len(f.sent) != 2 {
		t.Fatalf("an unchanged save sent an update: %v", f.sent)
	}

	// A refused token: shown in the answer and in the health checks; the
	// same token entered again is tried again.
	f.sendErr = &dyndnsError{"badauth", "ipv64.net refused the update token."}
	v = call("POST", "/dyndns/update", nil, 200)
	st = v["status"].(map[string]any)
	if st["code"] != "badauth" || st["error"] != "ipv64.net refused the update token." || len(f.sent) != 3 {
		t.Fatalf("status = %v, sent %d", st, len(f.sent))
	}
	health := func() map[string]any {
		for _, c := range call("GET", "/status", nil, 200)["checks"].([]any) {
			if c := c.(map[string]any); c["name"] == "Dynamic DNS" {
				return c
			}
		}
		return nil
	}
	if h := health(); h == nil || h["ok"] != false || h["detail"] != "ipv64.net refused the update token." {
		t.Errorf("health = %v", h)
	}
	f.sendErr = nil
	v = call("PATCH", "/dyndns", map[string]any{"token": testDynToken}, 200)
	if st := v["status"].(map[string]any); st["error"] != nil || st["lastOk"] == nil || len(f.sent) != 4 {
		t.Fatalf("after entering the token again: %v, sent %d", st, len(f.sent))
	}
	if h := health(); h == nil || h["ok"] != true || h["detail"] != "home.ipv64.de" {
		t.Errorf("health = %v", h)
	}

	// Off: no status, no health check, no Update now.
	v = call("PATCH", "/dyndns", map[string]any{"enabled": false}, 200)
	if v["status"] != nil || v["hasToken"] != true || health() != nil {
		t.Errorf("off = %v", v)
	}
	call("POST", "/dyndns/update", nil, 400)
	if len(f.sent) != 4 {
		t.Errorf("sent %v", f.sent)
	}
}

// A config.json from before Dynamic DNS loads, and the section survives a
// load.
func TestDynDNSConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	store, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := store.Get().DynDNS; c.Enabled || c.Domain != "" || !c.v4() || !c.v6() {
		t.Fatalf("default = %+v", c)
	}
	no := false
	if err := store.Update(func(c *Config) error {
		c.DynDNS = DynDNSConfig{Enabled: true, Domain: "home.ipv64.de", Token: testDynToken, IPv6: &no}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *Config) error { c.DynDNS.Token = ""; return nil }); err == nil {
		t.Error("on without a token was saved")
	}
	again, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := again.Get().DynDNS; !c.Enabled || c.Domain != "home.ipv64.de" || c.Token != testDynToken || !c.v4() || c.v6() {
		t.Errorf("loaded = %+v", c)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("config.json mode = %v", fi.Mode().Perm())
	}
}
