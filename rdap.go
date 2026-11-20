package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	ianaBootstrapIPv4URL = "https://data.iana.org/rdap/ipv4.json"
	ianaBootstrapIPv6URL = "https://data.iana.org/rdap/ipv6.json"
	rdapFallbackBaseURL  = "https://rdap.org/"
	rdapCacheTTL         = 6 * time.Hour
	rdapCacheMaxEntries  = 1024
	rdapMaxResponseBytes = 2 << 20 // 2 MiB
)

type WHOISInfo struct {
	IP         string   `json:"ip"`
	RIR        string   `json:"rir,omitempty"`
	CIDRs      []string `json:"cidrs,omitempty"`
	Range      string   `json:"range,omitempty"`
	NetName    string   `json:"netname,omitempty"`
	Handle     string   `json:"handle,omitempty"`
	Type       string   `json:"type,omitempty"`
	Org        string   `json:"org,omitempty"`
	Country    string   `json:"country,omitempty"`
	Status     []string `json:"status,omitempty"`
	AbuseEmail string   `json:"abuse_email,omitempty"`
	AbusePhone string   `json:"abuse_phone,omitempty"`
	Registered string   `json:"registered,omitempty"`
	Changed    string   `json:"changed,omitempty"`
	Cached     bool     `json:"cached,omitempty"`
}

type bootstrapEntry struct {
	prefix netip.Prefix
	url    string
}

type rdapCacheEntry struct {
	prefixes []netip.Prefix
	info     WHOISInfo
	expires  time.Time
}

type RDAPClient struct {
	httpClient *http.Client

	bootMu       sync.RWMutex
	v4Entries    []bootstrapEntry
	v6Entries    []bootstrapEntry
	v4Loaded     bool
	v6Loaded     bool
	v4RemoteURL  string
	v6RemoteURL  string
	fallbackBase string

	cacheMu sync.RWMutex
	cache   []rdapCacheEntry
}

func NewRDAPClient(v4BootstrapPath, v6BootstrapPath string) *RDAPClient {
	c := &RDAPClient{
		httpClient: &http.Client{
			Timeout: 4 * time.Second,
		},
		v4RemoteURL:  ianaBootstrapIPv4URL,
		v6RemoteURL:  ianaBootstrapIPv6URL,
		fallbackBase: rdapFallbackBaseURL,
	}
	if v4BootstrapPath != "" {
		if entries, err := loadBootstrapFile(v4BootstrapPath); err == nil {
			c.v4Entries = entries
			c.v4Loaded = true
			log.Printf("loaded RDAP IPv4 bootstrap (%d prefixes)", len(entries))
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("warning: failed to load RDAP IPv4 bootstrap %q: %v", v4BootstrapPath, err)
		}
	}
	if v6BootstrapPath != "" {
		if entries, err := loadBootstrapFile(v6BootstrapPath); err == nil {
			c.v6Entries = entries
			c.v6Loaded = true
			log.Printf("loaded RDAP IPv6 bootstrap (%d prefixes)", len(entries))
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("warning: failed to load RDAP IPv6 bootstrap %q: %v", v6BootstrapPath, err)
		}
	}
	return c
}

type ianaBootstrap struct {
	Services [][][]string `json:"services"`
}

func loadBootstrapFile(path string) ([]bootstrapEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseBootstrap(data)
}

func parseBootstrap(data []byte) ([]bootstrapEntry, error) {
	var b ianaBootstrap
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	var entries []bootstrapEntry
	for _, svc := range b.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		baseURL := pickHTTPSURL(svc[1])
		if baseURL == "" {
			continue
		}
		for _, pStr := range svc[0] {
			p, err := netip.ParsePrefix(pStr)
			if err != nil {
				continue
			}
			entries = append(entries, bootstrapEntry{
				prefix: p.Masked(),
				url:    baseURL,
			})
		}
	}
	// Longest prefix match first.
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].prefix.Bits() > entries[j].prefix.Bits()
	})
	return entries, nil
}

func pickHTTPSURL(urls []string) string {
	for _, u := range urls {
		if strings.HasPrefix(u, "https://") {
			return ensureTrailingSlash(u)
		}
	}
	if len(urls) > 0 {
		return ensureTrailingSlash(urls[0])
	}
	return ""
}

func ensureTrailingSlash(u string) string {
	if strings.HasSuffix(u, "/") {
		return u
	}
	return u + "/"
}

func (c *RDAPClient) baseURLFor(ctx context.Context, ip netip.Addr) string {
	isV4 := ip.Is4()
	c.bootMu.RLock()
	loaded := c.v6Loaded
	entries := c.v6Entries
	if isV4 {
		loaded = c.v4Loaded
		entries = c.v4Entries
	}
	c.bootMu.RUnlock()

	if !loaded {
		entries = c.fetchBootstrap(ctx, isV4)
	}

	for _, e := range entries {
		if e.prefix.Contains(ip) {
			return e.url
		}
	}
	return c.fallbackBase
}

func (c *RDAPClient) fetchBootstrap(ctx context.Context, isV4 bool) []bootstrapEntry {
	c.bootMu.Lock()
	defer c.bootMu.Unlock()

	if isV4 && c.v4Loaded {
		return c.v4Entries
	}
	if !isV4 && c.v6Loaded {
		return c.v6Entries
	}

	u := c.v6RemoteURL
	if isV4 {
		u = c.v4RemoteURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "ip.kucharczyk.im/1.0")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("warning: failed to fetch IANA RDAP bootstrap %q: %v", u, err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, rdapMaxResponseBytes))
	if err != nil {
		return nil
	}
	entries, err := parseBootstrap(body)
	if err != nil {
		return nil
	}
	if isV4 {
		c.v4Entries = entries
		c.v4Loaded = true
	} else {
		c.v6Entries = entries
		c.v6Loaded = true
	}
	return entries
}

func (c *RDAPClient) cacheLookup(ip netip.Addr) (WHOISInfo, bool) {
	now := time.Now()
	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()

	var best *rdapCacheEntry
	bestBits := -1
	for i := range c.cache {
		e := &c.cache[i]
		if now.After(e.expires) {
			continue
		}
		for _, p := range e.prefixes {
			if p.Contains(ip) && p.Bits() > bestBits {
				best = e
				bestBits = p.Bits()
			}
		}
	}
	if best == nil {
		return WHOISInfo{}, false
	}
	info := best.info
	info.IP = ip.String()
	info.Cached = true
	return info, true
}

func (c *RDAPClient) cacheStore(prefixes []netip.Prefix, info WHOISInfo) {
	if len(prefixes) == 0 {
		return
	}
	now := time.Now()
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()

	// Prune expired entries when nearing capacity.
	if len(c.cache) >= rdapCacheMaxEntries {
		kept := c.cache[:0]
		for _, e := range c.cache {
			if now.Before(e.expires) {
				kept = append(kept, e)
			}
		}
		c.cache = kept
		if len(c.cache) >= rdapCacheMaxEntries {
			// Evict oldest half.
			c.cache = c.cache[len(c.cache)/2:]
		}
	}

	stored := info
	stored.Cached = false
	c.cache = append(c.cache, rdapCacheEntry{
		prefixes: prefixes,
		info:     stored,
		expires:  now.Add(rdapCacheTTL),
	})
}

func (c *RDAPClient) Lookup(ctx context.Context, ip netip.Addr) (WHOISInfo, error) {
	ip = ip.Unmap()
	if scope := nonGlobalScope(ip); scope != "" {
		return WHOISInfo{
			IP:     ip.String(),
			Status: []string{scope},
		}, nil
	}

	if cached, ok := c.cacheLookup(ip); ok {
		return cached, nil
	}

	baseURL := c.baseURLFor(ctx, ip)
	targetURL := baseURL + "ip/" + ip.String()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return WHOISInfo{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "ip.kucharczyk.im/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return WHOISInfo{}, fmt.Errorf("rdap request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return WHOISInfo{}, fmt.Errorf("rdap server returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, rdapMaxResponseBytes))
	if err != nil {
		return WHOISInfo{}, fmt.Errorf("reading rdap response: %w", err)
	}

	info, prefixes, err := parseRDAPResponse(ip, resp.Request.URL.String(), body)
	if err != nil {
		return WHOISInfo{}, err
	}

	if len(prefixes) == 0 {
		prefixes = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
	}
	c.cacheStore(prefixes, info)
	return info, nil
}

type rdapResponse struct {
	Handle       string   `json:"handle"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Country      string   `json:"country"`
	Status       []string `json:"status"`
	StartAddress string   `json:"startAddress"`
	EndAddress   string   `json:"endAddress"`
	Port43       string   `json:"port43"`
	CIDRs        []struct {
		V4Prefix string `json:"v4prefix"`
		V6Prefix string `json:"v6prefix"`
		Length   int    `json:"length"`
	} `json:"cidr0_cidrs"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []rdapEntity `json:"entities"`
}

type rdapEntity struct {
	Handle     string       `json:"handle"`
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

func parseRDAPResponse(ip netip.Addr, finalURL string, body []byte) (WHOISInfo, []netip.Prefix, error) {
	var raw rdapResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return WHOISInfo{}, nil, fmt.Errorf("decoding rdap json: %w", err)
	}

	info := WHOISInfo{
		IP:      ip.String(),
		RIR:     inferRIR(finalURL, raw.Port43),
		NetName: strings.TrimSpace(raw.Name),
		Handle:  strings.TrimSpace(raw.Handle),
		Type:    strings.TrimSpace(raw.Type),
		Country: strings.TrimSpace(raw.Country),
		Status:  raw.Status,
	}

	if raw.StartAddress != "" && raw.EndAddress != "" {
		info.Range = fmt.Sprintf("%s - %s", raw.StartAddress, raw.EndAddress)
	}

	var prefixes []netip.Prefix
	for _, c := range raw.CIDRs {
		addrStr := c.V4Prefix
		if addrStr == "" {
			addrStr = c.V6Prefix
		}
		if addrStr == "" {
			continue
		}
		cidrStr := fmt.Sprintf("%s/%d", addrStr, c.Length)
		if p, err := netip.ParsePrefix(cidrStr); err == nil {
			p = p.Masked()
			prefixes = append(prefixes, p)
			info.CIDRs = append(info.CIDRs, p.String())
		}
	}

	for _, ev := range raw.Events {
		date := shortDate(ev.Date)
		switch strings.ToLower(ev.Action) {
		case "registration":
			if info.Registered == "" {
				info.Registered = date
			}
		case "last changed":
			if info.Changed == "" {
				info.Changed = date
			}
		}
	}

	var fallbackOrg string
	extractEntities(raw.Entities, &info, &fallbackOrg)
	if info.Org == "" {
		info.Org = fallbackOrg
	}

	return info, prefixes, nil
}

func extractEntities(entities []rdapEntity, info *WHOISInfo, fallbackOrg *string) {
	for _, ent := range entities {
		fn, email, phone := parseVCard(ent.VCardArray)
		hasRole := func(target string) bool {
			for _, r := range ent.Roles {
				if strings.EqualFold(r, target) {
					return true
				}
			}
			return false
		}

		if hasRole("registrant") && fn != "" && info.Org == "" {
			info.Org = fn
		}
		if hasRole("abuse") {
			if email != "" && info.AbuseEmail == "" {
				info.AbuseEmail = email
			}
			if phone != "" && info.AbusePhone == "" {
				info.AbusePhone = phone
			}
		}
		if *fallbackOrg == "" && fn != "" && (hasRole("administrative") || hasRole("technical") || len(ent.Roles) == 0) {
			*fallbackOrg = fn
		}
		if len(ent.Entities) > 0 {
			extractEntities(ent.Entities, info, fallbackOrg)
		}
	}
}

func parseVCard(vcard []any) (fn, email, phone string) {
	if len(vcard) < 2 {
		return "", "", ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return "", "", ""
	}
	for _, item := range props {
		arr, ok := item.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		propName, _ := arr[0].(string)
		val, _ := arr[3].(string)
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		switch strings.ToLower(propName) {
		case "fn":
			if fn == "" {
				fn = val
			}
		case "email":
			if email == "" {
				email = val
			}
		case "tel":
			if phone == "" {
				phone = strings.TrimPrefix(val, "tel:")
			}
		}
	}
	return fn, email, phone
}

func inferRIR(urlStr, port43 string) string {
	combined := strings.ToLower(urlStr + " " + port43)
	switch {
	case strings.Contains(combined, "arin"):
		return "ARIN"
	case strings.Contains(combined, "ripe"):
		return "RIPE NCC"
	case strings.Contains(combined, "apnic"):
		return "APNIC"
	case strings.Contains(combined, "lacnic"):
		return "LACNIC"
	case strings.Contains(combined, "afrinic"):
		return "AFRINIC"
	default:
		return ""
	}
}

func shortDate(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func nonGlobalScope(ip netip.Addr) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private"
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return "link-local"
	case ip.IsMulticast():
		return "multicast"
	case ip.IsUnspecified():
		return "unspecified"
	default:
		return ""
	}
}
