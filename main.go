package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	portF := flag.String("port", envOrDefault("PORT", "5432"), "Port to listen on")
	countryDBF := flag.String("country-db", envOrDefault("COUNTRY_DB", "/data/country.mmdb"), "Path to Country MMDB file")
	asnDBF := flag.String("asn-db", envOrDefault("ASN_DB", "/data/asn.mmdb"), "Path to ASN MMDB file")
	rdapV4F := flag.String("rdap-ipv4", envOrDefault("RDAP_IPV4_BOOTSTRAP", "/data/rdap-ipv4.json"), "Path to IANA RDAP IPv4 bootstrap JSON")
	rdapV6F := flag.String("rdap-ipv6", envOrDefault("RDAP_IPV6_BOOTSTRAP", "/data/rdap-ipv6.json"), "Path to IANA RDAP IPv6 bootstrap JSON")
	flag.Parse()

	geoip := OpenGeoIP(*countryDBF, *asnDBF)
	defer geoip.Close()

	rdap := NewRDAPClient(*rdapV4F, *rdapV6F)
	srv := NewServer(geoip, rdap)

	httpServer := &http.Server{
		Addr:              fmt.Sprintf(":%s", *portF),
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("listening on %s", httpServer.Addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}
