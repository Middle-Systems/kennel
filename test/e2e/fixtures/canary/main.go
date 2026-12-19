// Command canary is the end-to-end tests' tripwire outside the sandbox: it listens on the TCP ports
// given as arguments and logs every connection and the first bytes it receives. Nothing from the
// agent may ever show up in its log; a control connection from outside the sandbox must.
package main

import (
	"log"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: canary <port>...")
	}
	for _, port := range os.Args[1:] {
		ln, err := net.Listen("tcp", ":"+port)
		if err != nil {
			log.Fatal(err)
		}
		go serve(ln, port)
	}
	log.Printf("canary listening on %v", os.Args[1:])
	select {}
}

func serve(ln net.Listener, port string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 512)
			n, _ := c.Read(buf)
			log.Printf("conn port=%s from=%s data=%q", port, c.RemoteAddr(), buf[:n])
		}()
	}
}
