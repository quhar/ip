package main

import (
	"errors"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

type GeoIP struct {
	countryDB *maxminddb.Reader
	asnDB     *maxminddb.Reader
}

type CountryInfo struct {
	ISOCode string `json:"iso_code,omitempty"`
	Name    string `json:"name,omitempty"`
}

type ASNInfo struct {
	Number       uint32 `json:"number,omitempty"`
	Organization string `json:"organization,omitempty"`
	Prefix       string `json:"prefix,omitempty"`
}

func OpenGeoIP(countryPath, asnPath string) *GeoIP {
	g := &GeoIP{}
	if countryPath != "" {
		r, err := maxminddb.Open(countryPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("warning: failed to open country DB %q: %v", countryPath, err)
			} else {
				log.Printf("info: country DB %q not found; country lookups disabled", countryPath)
			}
		} else {
			g.countryDB = r
			log.Printf("loaded country DB %q (%s)", countryPath, r.Metadata.DatabaseType)
		}
	}
	if asnPath != "" {
		r, err := maxminddb.Open(asnPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("warning: failed to open ASN DB %q: %v", asnPath, err)
			} else {
				log.Printf("info: ASN DB %q not found; ASN lookups disabled", asnPath)
			}
		} else {
			g.asnDB = r
			log.Printf("loaded ASN DB %q (%s)", asnPath, r.Metadata.DatabaseType)
		}
	}
	return g
}

func (g *GeoIP) Close() {
	if g == nil {
		return
	}
	if g.countryDB != nil {
		_ = g.countryDB.Close()
	}
	if g.asnDB != nil {
		_ = g.asnDB.Close()
	}
}

func (g *GeoIP) LookupCountry(ip netip.Addr) CountryInfo {
	if g == nil || g.countryDB == nil || !ip.IsValid() {
		return CountryInfo{}
	}
	var rec struct {
		Country struct {
			ISOCode string            `maxminddb:"iso_code"`
			Names   map[string]string `maxminddb:"names"`
		} `maxminddb:"country"`
		// IPinfo Lite flat schema fallback
		CountryCode string `maxminddb:"country_code"`
		CountryName string `maxminddb:"country_name"`
	}
	res := g.countryDB.Lookup(ip)
	if !res.Found() || res.Err() != nil {
		return CountryInfo{}
	}
	if err := res.Decode(&rec); err != nil {
		return CountryInfo{}
	}
	code := rec.Country.ISOCode
	name := rec.Country.Names["en"]
	if code == "" {
		code = rec.CountryCode
	}
	if name == "" {
		name = rec.CountryName
	}
	return CountryInfo{
		ISOCode: code,
		Name:    name,
	}
}

func (g *GeoIP) LookupASN(ip netip.Addr) ASNInfo {
	if g == nil || g.asnDB == nil || !ip.IsValid() {
		return ASNInfo{}
	}
	var rec struct {
		// MaxMind GeoLite2-ASN & DB-IP top-level fields
		Number       uint32 `maxminddb:"autonomous_system_number"`
		Organization string `maxminddb:"autonomous_system_organization"`
		// DB-IP Lite nested traits fallback
		Traits struct {
			Number       uint32 `maxminddb:"autonomous_system_number"`
			Organization string `maxminddb:"autonomous_system_organization"`
		} `maxminddb:"traits"`
		// IPinfo Lite string ASN fallback (e.g. "AS15169")
		ASN    string `maxminddb:"asn"`
		ASName string `maxminddb:"as_name"`
	}
	res := g.asnDB.Lookup(ip)
	if !res.Found() || res.Err() != nil {
		return ASNInfo{}
	}
	if err := res.Decode(&rec); err != nil {
		return ASNInfo{}
	}

	num := rec.Number
	org := rec.Organization
	if num == 0 {
		num = rec.Traits.Number
	}
	if org == "" {
		org = rec.Traits.Organization
	}
	if num == 0 && rec.ASN != "" {
		s := strings.TrimPrefix(strings.ToUpper(rec.ASN), "AS")
		if n, err := strconv.ParseUint(s, 10, 32); err == nil {
			num = uint32(n)
		}
	}
	if org == "" {
		org = rec.ASName
	}

	var prefix string
	if p := res.Prefix(); p.IsValid() && (num != 0 || org != "") {
		prefix = p.String()
	}

	return ASNInfo{
		Number:       num,
		Organization: org,
		Prefix:       prefix,
	}
}
