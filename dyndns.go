package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Dynamic DNS keeps a host name at ipv64.net pointing at this server. The
// public IPv4 address is looked up at ipv64.net, because a server behind a
// router does not know it; the IPv6 address is read from the uplink
// interface. ipv64.net counts every address it is sent against a daily
// limit (64 on a free account), also when nothing changed, so it is told
// only about changes, plus once a day to repair drift.
//
// Variables, not constants: the tests point them at a local server.
var (
	ipv64LookupURL = "https://ipv4.ipv64.net/api/v2/ip"
	ipv64UpdateURL = "https://ipv64.net/nic/update"
)

const (
	dyndnsCheckFreq   = 5 * time.Minute
	dyndnsRefreshFreq = 24 * time.Hour
	dyndnsQuotaWait   = time.Hour
	dyndnsCooldown    = 15 * time.Second // ipv64.net allows three updates in ten seconds
)

// DynDNSConfig is the dyndns section of config.json.
type DynDNSConfig struct {
	Enabled bool   `json:"enabled"`
	Domain  string `json:"domain"`
	Token   string `json:"token"`          // Domain Update Token; never returned by the API
	IPv4    *bool  `json:"ipv4,omitempty"` // default on
	IPv6    *bool  `json:"ipv6,omitempty"` // default on
}

func (c DynDNSConfig) v4() bool { return c.IPv4 == nil || *c.IPv4 }
func (c DynDNSConfig) v6() bool { return c.IPv6 == nil || *c.IPv6 }

func (c DynDNSConfig) same(o DynDNSConfig) bool {
	return c.Enabled == o.Enabled && c.Domain == o.Domain && c.Token == o.Token && c.v4() == o.v4() && c.v6() == o.v6()
}

var dyndnsTokenRe = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)

func (c DynDNSConfig) validate() error {
	if c.Domain != "" && (c.Domain != strings.ToLower(c.Domain) || !domainRe.MatchString(c.Domain)) {
		return fmt.Errorf("dynamic DNS: %q is not a host name", c.Domain)
	}
	if c.Token != "" && !dyndnsTokenRe.MatchString(c.Token) {
		return errors.New("dynamic DNS: the update token is 32 letters and digits")
	}
	if !c.Enabled {
		return nil
	}
	if c.Domain == "" || c.Token == "" {
		return errors.New("dynamic DNS: enter the host name and the Domain Update Token and save them first")
	}
	if !c.v4() && !c.v6() {
		return errors.New("dynamic DNS: update IPv4, IPv6 or both")
	}
	return nil
}

// DynDNSAddr is one address family in the status.
type DynDNSAddr struct {
	Addr    string     `json:"addr"`
	Prev    string     `json:"prev,omitempty"` // the address before the last change
	Changed *time.Time `json:"changed,omitempty"`
}

type DynDNSStatus struct {
	Checked *time.Time  `json:"checked"` // last look at the public addresses
	LastOK  *time.Time  `json:"lastOk"`  // last time the host name was known to be right
	Error   string      `json:"error,omitempty"`
	Code    string      `json:"code,omitempty"` // lookup, badauth, nohost, quota, cooldown, failed
	V4      *DynDNSAddr `json:"v4"`
	V6      *DynDNSAddr `json:"v6"`
}

// DynDNSView is what the API returns: the settings without the token, and
// the status while it is on.
type DynDNSView struct {
	Enabled  bool          `json:"enabled"`
	Provider string        `json:"provider"`
	Domain   string        `json:"domain"`
	HasToken bool          `json:"hasToken"`
	IPv4     bool          `json:"ipv4"`
	IPv6     bool          `json:"ipv6"`
	Status   *DynDNSStatus `json:"status"`
}

// dyndnsError is an answer from ipv64.net that is not a success.
type dyndnsError struct {
	code string // badauth, nohost, quota, cooldown, failed
	msg  string
}

func (e *dyndnsError) Error() string { return e.msg }

type DynDNS struct {
	kick    chan struct{}
	lookup4 func(ctx context.Context) (netip.Addr, error)                      // replaced in tests
	addr6   func() (netip.Addr, bool)                                          // the uplink's IPv6 address
	send    func(ctx context.Context, c DynDNSConfig, v4, v6 netip.Addr) error // replaced in tests
	now     func() time.Time                                                   // replaced in tests
	changed func(domain string, family string, from, to netip.Addr)            // logs a change
	soon    func()                                                             // wakes the loop after the cooldown; replaced in tests
	run     sync.Mutex                                                         // one check at a time

	mu     sync.Mutex
	cfg    DynDNSConfig
	st     DynDNSStatus
	sent4  netip.Addr // what ipv64.net was last told
	sent6  netip.Addr
	sentAt time.Time
	halted bool      // the token or host name was refused: wait for new settings
	wait   time.Time // daily limit reached: no update before this
}

func newDynDNS(c DynDNSConfig, addr6 func() (netip.Addr, bool)) *DynDNS {
	d := &DynDNS{
		kick: make(chan struct{}, 1), cfg: c, addr6: addr6, now: time.Now,
		lookup4: lookupPublicIPv4, send: sendIPv64,
		changed: func(domain, family string, from, to netip.Addr) {
			slog.Info("public "+family+" address changed", "audit", true, "actor", "Dynamic DNS", "host", domain, "from", from.String(), "to", to.String())
		},
	}
	d.soon = func() { time.AfterFunc(dyndnsCooldown, d.wake) }
	return d
}

// Set applies the settings. A change starts over: what was sent and an
// earlier refusal are forgotten, and the loop checks at once.
func (d *DynDNS) Set(c DynDNSConfig) {
	if d == nil {
		return
	}
	d.mu.Lock()
	same := d.cfg.same(c)
	d.mu.Unlock()
	if !same {
		d.Restart(c)
	}
}

// Restart applies the settings and starts over in any case. The API calls
// it after a save, so a token that was entered again is tried again.
func (d *DynDNS) Restart(c DynDNSConfig) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.cfg = c
	d.st = DynDNSStatus{}
	d.sent4, d.sent6, d.sentAt = netip.Addr{}, netip.Addr{}, time.Time{}
	d.halted, d.wait = false, time.Time{}
	d.mu.Unlock()
	d.wake()
}

func (d *DynDNS) wake() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

func (d *DynDNS) Run(stop <-chan struct{}) {
	t := time.NewTicker(dyndnsCheckFreq)
	defer t.Stop()
	for {
		d.Check(context.Background(), false)
		select {
		case <-stop:
			return
		case <-t.C:
		case <-d.kick:
		}
	}
}

// Check looks up the public addresses and tells ipv64.net when they differ
// from what it was last told. force sends in any case, also after a refusal
// or while waiting for the daily limit: that is the Update now button.
func (d *DynDNS) Check(ctx context.Context, force bool) {
	if d == nil {
		return
	}
	d.run.Lock()
	defer d.run.Unlock()
	d.mu.Lock()
	c := d.cfg
	d.mu.Unlock()
	if !c.Enabled {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var a4, a6 netip.Addr
	var lookupErr error
	if c.v4() {
		a4, lookupErr = d.lookup4(ctx)
	}
	if c.v6() {
		a6, _ = d.addr6()
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.cfg.same(c) {
		return // the settings changed meanwhile; the loop checks again
	}
	now := d.now()
	d.st.Checked = &now
	if lookupErr != nil {
		d.fail("lookup", "Could not look up the public IPv4 address: "+plainErr(lookupErr)+".")
		return
	}
	d.st.V4, d.st.V6 = d.shown(d.st.V4, a4), d.shown(d.st.V6, a6)
	if !a4.IsValid() && !a6.IsValid() {
		d.fail("lookup", "This server has no public IPv6 address on its uplink interface.")
		return
	}
	differs := (a4.IsValid() && a4 != d.sent4) || (a6.IsValid() && a6 != d.sent6)
	if !force {
		if d.halted || now.Before(d.wait) {
			return // the error stays as it is
		}
		if !differs && now.Sub(d.sentAt) < dyndnsRefreshFreq {
			d.st.LastOK, d.st.Error, d.st.Code = &now, "", ""
			return
		}
	}

	d.mu.Unlock()
	err := d.send(ctx, c, a4, a6)
	d.mu.Lock()
	if !d.cfg.same(c) {
		return
	}
	now = d.now()
	if err != nil {
		var de *dyndnsError
		if !errors.As(err, &de) {
			de = &dyndnsError{"failed", "The update at ipv64.net failed: " + plainErr(err) + "."}
		}
		switch de.code {
		case "badauth", "nohost":
			d.halted = true
		case "quota":
			d.wait = now.Add(dyndnsQuotaWait)
		case "cooldown":
			if d.st.Code != "cooldown" { // once; after that the loop's own pace
				d.soon()
			}
		}
		d.fail(de.code, de.msg)
		return
	}
	d.halted, d.wait = false, time.Time{}
	d.note(c.Domain, "IPv4", d.st.V4, d.sent4, a4, now)
	d.note(c.Domain, "IPv6", d.st.V6, d.sent6, a6, now)
	if a4.IsValid() {
		d.sent4 = a4
	}
	if a6.IsValid() {
		d.sent6 = a6
	}
	d.sentAt = now
	d.st.LastOK, d.st.Error, d.st.Code = &now, "", ""
}

// shown keeps the status entry of a family in step with the address found.
func (d *DynDNS) shown(cur *DynDNSAddr, a netip.Addr) *DynDNSAddr {
	if !a.IsValid() {
		return nil
	}
	if cur == nil {
		return &DynDNSAddr{Addr: a.String()}
	}
	if cur.Addr != a.String() {
		return &DynDNSAddr{Addr: a.String(), Prev: cur.Prev, Changed: cur.Changed}
	}
	return cur
}

// note records and logs that ipv64.net now has a different address than
// before. The first update after a start is not a change.
func (d *DynDNS) note(domain, family string, f *DynDNSAddr, from, to netip.Addr, now time.Time) {
	if f == nil || !to.IsValid() || !from.IsValid() || from == to {
		return
	}
	f.Prev, f.Changed = from.String(), &now
	d.changed(domain, family, from, to)
}

func (d *DynDNS) fail(code, msg string) {
	if d.st.Error != msg {
		slog.Warn("dynamic DNS: "+msg, "code", code)
	}
	d.st.Error, d.st.Code = msg, code
}

// View returns the settings and, while Dynamic DNS is on, the status.
func (d *DynDNS) View(c DynDNSConfig) DynDNSView {
	v := DynDNSView{Enabled: c.Enabled, Provider: "ipv64", Domain: c.Domain, HasToken: c.Token != "", IPv4: c.v4(), IPv6: c.v6()}
	if d == nil || !c.Enabled {
		return v
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.st
	v.Status = &st
	return v
}

// HealthCheck is the Dynamic DNS line of the health card; ok is false while
// Dynamic DNS is off.
func (d *DynDNS) HealthCheck(c DynDNSConfig) (Check, bool) {
	if d == nil || !c.Enabled {
		return Check{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Error != "" {
		return Check{Name: "Dynamic DNS", OK: false, Detail: d.st.Error}, true
	}
	return Check{Name: "Dynamic DNS", OK: true, Detail: c.Domain}, true
}

// plainErr drops the URL that Go puts into the errors of HTTP requests.
func plainErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

func dyndnsRequest(ctx context.Context, cl *http.Client, u string, token string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", appName+"/"+strings.TrimPrefix(version, "v"))
	if token != "" {
		// In a header, so the token is in no URL and no log.
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, b, nil
}

// ipv4Client connects over IPv4 only, so the lookup sees the IPv4 address
// also on a server with IPv6.
var ipv4Client = &http.Client{Transport: &http.Transport{
	Proxy: http.ProxyFromEnvironment,
	DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", addr)
	},
	TLSHandshakeTimeout: 10 * time.Second,
	IdleConnTimeout:     30 * time.Second,
}}

// lookupPublicIPv4 asks ipv64.net which IPv4 address this server reaches
// the internet with. The lookup needs no account and is not an update.
func lookupPublicIPv4(ctx context.Context) (netip.Addr, error) {
	code, body, err := dyndnsRequest(ctx, ipv4Client, ipv64LookupURL, "")
	if err != nil {
		return netip.Addr{}, err
	}
	if code != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("HTTP %d from ipv64.net", code)
	}
	var r struct {
		Data struct {
			IP string `json:"ip"`
		} `json:"data"`
	}
	_ = json.Unmarshal(body, &r)
	ip, err := netip.ParseAddr(r.Data.IP)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return netip.Addr{}, errors.New("unexpected answer from ipv64.net")
	}
	return ip, nil
}

// sendIPv64 sets the A and AAAA records of the domain. An invalid address
// leaves that record as it is.
func sendIPv64(ctx context.Context, c DynDNSConfig, v4, v6 netip.Addr) error {
	q := url.Values{"domain": {c.Domain}, "output": {"full"}}
	if v4.IsValid() {
		q.Set("ip", v4.String())
	}
	if v6.IsValid() {
		q.Set("ip6", v6.String())
	}
	code, body, err := dyndnsRequest(ctx, http.DefaultClient, ipv64UpdateURL+"?"+q.Encode(), c.Token)
	if err != nil {
		return err
	}
	var r struct {
		Info string `json:"info"`
	}
	_ = json.Unmarshal(body, &r)
	switch {
	case code == http.StatusOK && (r.Info == "good" || r.Info == "nochg"):
		return nil
	case code == http.StatusUnauthorized:
		return &dyndnsError{"badauth", "ipv64.net refused the update token. Enter the Domain Update Token of " + c.Domain + " again; " + appName + " tries again when you save."}
	case code == http.StatusNotFound:
		return &dyndnsError{"nohost", "ipv64.net does not know " + c.Domain + " with this token. Check the host name and the token; " + appName + " tries again when you save."}
	case code == http.StatusTooManyRequests && strings.Contains(strings.ToLower(r.Info), "cooldown"):
		return &dyndnsError{"cooldown", "ipv64.net asked to slow down. " + appName + " tries again in a moment."}
	case code == http.StatusTooManyRequests:
		return &dyndnsError{"quota", "ipv64.net accepts no more updates today (64 a day on a free account), so " + c.Domain + " may still point at the old address. " + appName + " tries again every hour."}
	}
	info := r.Info
	if len(info) > 80 {
		info = info[:80]
	}
	if info == "" {
		return &dyndnsError{"failed", fmt.Sprintf("The update at ipv64.net failed: HTTP %d.", code)}
	}
	return &dyndnsError{"failed", fmt.Sprintf("The update at ipv64.net failed: HTTP %d, %s.", code, strings.TrimRight(info, "."))}
}

// --- API ---

func (a *App) dyndnsView() DynDNSView { return a.dyndns.View(a.store.Get().DynDNS) }

func (a *App) getDynDNS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.dyndnsView())
}

// patchDynDNS saves the settings and, while Dynamic DNS is on, checks at
// once, so the answer already tells whether ipv64.net took the update. A
// token that is left out stays as it is.
func (a *App) patchDynDNS(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool   `json:"enabled"`
		Domain  *string `json:"domain"`
		Token   *string `json:"token"`
		IPv4    *bool   `json:"ipv4"`
		IPv6    *bool   `json:"ipv6"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	var fields []string
	err := a.store.Update(func(c *Config) error {
		d := &c.DynDNS
		if in.Enabled != nil && *in.Enabled != d.Enabled {
			d.Enabled = *in.Enabled
			fields = append(fields, "enabled")
		}
		if in.Domain != nil {
			if v := strings.ToLower(strings.TrimSpace(*in.Domain)); v != d.Domain {
				d.Domain = v
				fields = append(fields, "domain")
			}
		}
		if in.Token != nil && strings.TrimSpace(*in.Token) != "" {
			d.Token = strings.TrimSpace(*in.Token)
			fields = append(fields, "token")
		}
		if in.IPv4 != nil && *in.IPv4 != d.v4() {
			d.IPv4 = in.IPv4
			fields = append(fields, "ipv4")
		}
		if in.IPv6 != nil && *in.IPv6 != d.v6() {
			d.IPv6 = in.IPv6
			fields = append(fields, "ipv6")
		}
		if err := d.validate(); err != nil {
			return &userError{strings.TrimPrefix(err.Error(), "dynamic DNS: ")}
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if len(fields) > 0 {
		a.audit(r, "dynamic DNS changed", "fields", fields)
		a.dyndns.Restart(a.store.Get().DynDNS)
		a.dyndns.Check(r.Context(), false)
	}
	writeJSON(w, http.StatusOK, a.dyndnsView())
}

// updateDynDNS is the Update now button.
func (a *App) updateDynDNS(w http.ResponseWriter, r *http.Request) {
	if a.dyndns == nil || !a.store.Get().DynDNS.Enabled {
		writeErr(w, badRequest("Dynamic DNS is switched off"))
		return
	}
	a.dyndns.Check(r.Context(), true)
	writeJSON(w, http.StatusOK, a.dyndnsView())
}
