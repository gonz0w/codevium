// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"time"
)

func main() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /quota", func(w http.ResponseWriter, r *http.Request) {
		account, tier := r.URL.Query().Get("account"), r.URL.Query().Get("tier")
		if account == "" || (tier != "standard" && tier != "bulk") {
			http.Error(w, "invalid account or tier", http.StatusBadRequest)
			return
		}
		fmt.Fprintln(w, quota(account, tier))
	})
	fmt.Println(listener.Addr().String())
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	log.Fatal(server.Serve(listener))
}
