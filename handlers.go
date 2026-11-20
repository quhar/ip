package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	ptrTimeout         = 500 * time.Millisecond
	ptrCacheTTL        = 10 * time.Minute
	ptrCacheMaxEntries = 1024
)

type ptrCacheEntry struct {
	ptr     string
	expires time.Time
}

type Server struct {
	geoip    *GeoIP
	rdap     *RDAPClient
	resolver interface {
		LookupAddr(ctx context.Context, addr string) ([]string, error)
	}

	ptrMu    sync.RWMutex
	ptrCache map[netip.Addr]ptrCacheEntry
}

func NewServer(geoip *GeoIP, rdap *RDAPClient) *Server {
	return &Server{
		geoip:    geoip,
		rdap:     rdap,
		resolver: net.DefaultResolver,
		ptrCache: make(map[netip.Addr]ptrCacheEntry),
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleRoot)
	mux.HandleFunc("GET /details", s.handleDetails)
	mux.HandleFunc("GET /details/{ip}", s.handleDetails)
	mux.HandleFunc("GET /whois", s.handleWHOIS)
	mux.HandleFunc("GET /whois/{ip}", s.handleWHOIS)
	mux.HandleFunc("GET /rdap", s.handleWHOIS)
	mux.HandleFunc("GET /rdap/{ip}", s.handleWHOIS)
	mux.HandleFunc("GET /ptr", s.handlePTR)
	mux.HandleFunc("GET /ptr/{ip}", s.handlePTR)
	mux.HandleFunc("GET /asn", s.handleASN)
	mux.HandleFunc("GET /asn/{ip}", s.handleASN)
	mux.HandleFunc("GET /country", s.handleCountry)
	mux.HandleFunc("GET /country/{ip}", s.handleCountry)
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	return withCommonHeaders(mux)
}

func withCommonHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type DetailsResponse struct {
	IP          string `json:"ip"`
	Family      string `json:"family"`
	Scope       string `json:"scope,omitempty"`
	Proto       string `json:"proto,omitempty"`
	HTTPVersion string `json:"http,omitempty"`
	TLSVersion  string `json:"tls,omitempty"`
	PTR         string `json:"ptr,omitempty"`
	ASN         uint32 `json:"asn,omitempty"`
	ASOrg       string `json:"as_org,omitempty"`
	Prefix      string `json:"prefix,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Country     string `json:"country,omitempty"`
	UserAgent   string `json:"user_agent,omitempty"`
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	ip, err := clientIP(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"ip": ip.String()})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, ip.String())
}

func (s *Server) handleDetails(w http.ResponseWriter, r *http.Request) {
	ip, isSelf, err := resolveTargetIP(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	details := DetailsResponse{
		IP:     ip.String(),
		Family: ipFamily(ip),
		Scope:  nonGlobalScope(ip),
	}

	if isSelf {
		details.Proto = clientScheme(r)
		details.HTTPVersion = strings.TrimSpace(r.Header.Get("X-Client-Proto"))
		if details.HTTPVersion == "" {
			details.HTTPVersion = r.Proto
		}
		if tlsVer := strings.TrimSpace(r.Header.Get("X-Client-TLS")); tlsVer != "" {
			details.TLSVersion = tlsVer
		}
		details.UserAgent = r.UserAgent()
	}

	if details.Scope == "" {
		country := s.geoip.LookupCountry(ip)
		details.CountryCode = country.ISOCode
		details.Country = country.Name

		asn := s.geoip.LookupASN(ip)
		details.ASN = asn.Number
		details.ASOrg = asn.Organization
		details.Prefix = asn.Prefix

		details.PTR = s.lookupPTR(r.Context(), ip)
	}

	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, details)
		return
	}

	var rows [][2]string
	addRow := func(k, v string) {
		if v != "" {
			rows = append(rows, [2]string{k, v})
		}
	}

	addRow("ip", details.IP)
	familyVal := details.Family
	if details.Scope != "" {
		familyVal += " (" + details.Scope + ")"
	}
	addRow("family", familyVal)
	addRow("proto", details.Proto)
	addRow("http", details.HTTPVersion)
	addRow("tls", details.TLSVersion)
	addRow("ptr", details.PTR)
	addRow("asn", formatASN(details.ASN, details.ASOrg))
	addRow("prefix", details.Prefix)
	addRow("country", formatCountry(details.CountryCode, details.Country))
	addRow("agent", details.UserAgent)

	writeKV(w, rows)
}

func (s *Server) handleWHOIS(w http.ResponseWriter, r *http.Request) {
	ip, _, err := resolveTargetIP(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	info, err := s.rdap.Lookup(r.Context(), ip)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, err.Error())
		return
	}

	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, info)
		return
	}

	var rows [][2]string
	addRow := func(k, v string) {
		if v != "" {
			rows = append(rows, [2]string{k, v})
		}
	}

	addRow("ip", info.IP)
	addRow("rir", info.RIR)
	addRow("cidr", strings.Join(info.CIDRs, ", "))
	addRow("range", info.Range)
	addRow("netname", info.NetName)
	addRow("handle", info.Handle)
	addRow("type", info.Type)
	addRow("org", info.Org)
	addRow("country", info.Country)
	addRow("status", strings.Join(info.Status, ", "))
	addRow("abuse", info.AbuseEmail)
	addRow("phone", info.AbusePhone)
	addRow("registered", info.Registered)
	addRow("changed", info.Changed)

	writeKV(w, rows)
}

func (s *Server) handlePTR(w http.ResponseWriter, r *http.Request) {
	ip, _, err := resolveTargetIP(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var ptr string
	if nonGlobalScope(ip) == "" {
		ptr = s.lookupPTR(r.Context(), ip)
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"ip": ip.String(), "ptr": ptr})
		return
	}
	if ptr == "" {
		writeError(w, r, http.StatusNotFound, "no PTR record found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, ptr)
}

func (s *Server) handleASN(w http.ResponseWriter, r *http.Request) {
	ip, _, err := resolveTargetIP(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var asn ASNInfo
	if nonGlobalScope(ip) == "" {
		asn = s.geoip.LookupASN(ip)
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, struct {
			IP string `json:"ip"`
			ASNInfo
		}{IP: ip.String(), ASNInfo: asn})
		return
	}
	formatted := formatASN(asn.Number, asn.Organization)
	if formatted == "" {
		writeError(w, r, http.StatusNotFound, "no ASN record found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, formatted)
}

func (s *Server) handleCountry(w http.ResponseWriter, r *http.Request) {
	ip, _, err := resolveTargetIP(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var country CountryInfo
	if nonGlobalScope(ip) == "" {
		country = s.geoip.LookupCountry(ip)
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, struct {
			IP string `json:"ip"`
			CountryInfo
		}{IP: ip.String(), CountryInfo: country})
		return
	}
	if country.ISOCode == "" {
		writeError(w, r, http.StatusNotFound, "no country record found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, country.ISOCode)
}

func (s *Server) lookupPTR(ctx context.Context, ip netip.Addr) string {
	now := time.Now()
	s.ptrMu.RLock()
	entry, ok := s.ptrCache[ip]
	s.ptrMu.RUnlock()
	if ok && now.Before(entry.expires) {
		return entry.ptr
	}

	lookupCtx, cancel := context.WithTimeout(ctx, ptrTimeout)
	defer cancel()

	var ptr string
	if names, err := s.resolver.LookupAddr(lookupCtx, ip.String()); err == nil && len(names) > 0 {
		ptr = strings.TrimSuffix(names[0], ".")
	}

	s.ptrMu.Lock()
	if len(s.ptrCache) >= ptrCacheMaxEntries {
		for k, v := range s.ptrCache {
			if now.After(v.expires) {
				delete(s.ptrCache, k)
			}
		}
		if len(s.ptrCache) >= ptrCacheMaxEntries {
			clear(s.ptrCache)
		}
	}
	s.ptrCache[ip] = ptrCacheEntry{ptr: ptr, expires: now.Add(ptrCacheTTL)}
	s.ptrMu.Unlock()

	return ptr
}

func resolveTargetIP(r *http.Request) (netip.Addr, bool, error) {
	if raw := strings.TrimSpace(r.PathValue("ip")); raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}, false, fmt.Errorf("%q is not a valid IP address", raw)
		}
		return ip.Unmap(), false, nil
	}
	ip, err := clientIP(r)
	if err != nil {
		return netip.Addr{}, false, err
	}
	return ip, true, nil
}

func clientIP(r *http.Request) (netip.Addr, error) {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for part := range strings.SplitSeq(xff, ",") {
			if ip, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
				return ip.Unmap(), nil
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip, err := netip.ParseAddr(xri); err == nil {
			return ip.Unmap(), nil
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap(), nil
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap(), nil
		}
	}
	if ip, err := netip.ParseAddr(r.RemoteAddr); err == nil {
		return ip.Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("could not determine valid client IP")
}

func clientScheme(r *http.Request) string {
	if xfp := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xfp != "" {
		if first, _, ok := strings.Cut(xfp, ","); ok {
			return strings.TrimSpace(first)
		}
		return xfp
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func ipFamily(ip netip.Addr) string {
	if ip.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

func formatASN(num uint32, org string) string {
	switch {
	case num != 0 && org != "":
		return fmt.Sprintf("AS%d (%s)", num, org)
	case num != 0:
		return fmt.Sprintf("AS%d", num)
	default:
		return org
	}
}

func formatCountry(code, name string) string {
	switch {
	case code != "" && name != "":
		return fmt.Sprintf("%s (%s)", code, name)
	case code != "":
		return code
	default:
		return name
	}
}

func wantsJSON(r *http.Request) bool {
	if strings.EqualFold(r.URL.Query().Get("format"), "json") {
		return true
	}
	if r.URL.Query().Has("json") {
		return true
	}
	for part := range strings.SplitSeq(r.Header.Get("Accept"), ",") {
		mediaType, _, _ := strings.Cut(part, ";")
		if strings.EqualFold(strings.TrimSpace(mediaType), "application/json") {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeKV(w http.ResponseWriter, rows [][2]string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	maxKey := 0
	for _, row := range rows {
		if len(row[0]) > maxKey {
			maxKey = len(row[0])
		}
	}
	for _, row := range rows {
		pad := strings.Repeat(" ", maxKey-len(row[0])+2)
		fmt.Fprintf(w, "%s:%s%s\n", row[0], pad, row[1])
	}
}

func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if wantsJSON(r) {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}
