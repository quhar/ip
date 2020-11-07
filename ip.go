package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
)

var (
	portF = flag.Int("port", 5432, "Port to listen on")
)

var headerKey = "X-Forwarded-For"

func fromRequest(req *http.Request) (net.IP, error) {
	log.Printf("%+v", req.Header)
	xff := req.Header.Get(headerKey)
	userIP := net.ParseIP(xff)
	if userIP == nil {
		return nil, fmt.Errorf("%q is not a valid IP", xff)
	}
	return userIP, nil
}

func getIP(w http.ResponseWriter, r *http.Request) {
	ip, err := fromRequest(r)
	if err != nil {
		http.Error(w, err.Error(), 500)
	}
	log.Printf("GetIP request from: %v", ip.String())
	//	log.Printf("Country: %v Region: %v City: %v Lat/Long: %v",
	//		r.Header.Get("X-Appengine-Country"), r.Header.Get("X-Appengine-Region"), r.Header.Get("X-Appengine-City"), r.Header.Get("X-Appengine-Citylatlong"))
	fmt.Fprintf(w, "%s\n", ip.String())
}

func main() {
	http.HandleFunc("/", getIP)

	port := os.Getenv("PORT")
	if port == "" {
		port = fmt.Sprintf("%d", *portF)
		log.Printf("Defaulting to port %s", port)
	}

	log.Printf("Listening on port %s", port)
	log.Fatal(http.ListenAndServe(fmt.Sprintf(":%s", port), nil))
}
