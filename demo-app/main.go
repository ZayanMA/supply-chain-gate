package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from demo-app\nbuild: %s\ntime: %s\n",
			os.Getenv("BUILD_SHA"),
			time.Now().UTC().Format(time.RFC3339),
		)
	})
	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "ok")
	})

	log.Printf("demo-app listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
