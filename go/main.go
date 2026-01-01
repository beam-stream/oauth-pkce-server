package main

import (
	"fmt"
	"net"
	"os"
)

func main() {
	// The client secret comes from the environment and is never logged.
	c := configFrom(os.LookupEnv)
	a, err := newApp(c.clientID, c.clientSecret, c.redirectURI, c.scopes)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(c.listenHost, c.listenPort))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Listening on %s:%d\n", c.listenHost, ln.Addr().(*net.TCPAddr).Port)
	fmt.Fprintln(os.Stderr, newServer("", a).Serve(ln))
	os.Exit(1)
}
