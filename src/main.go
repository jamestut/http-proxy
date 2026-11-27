package main

import "http-proxy/internal/cli"

var program = cli.Program{
	Name:        "http-proxy",
	Description: "HTTP proxy that forwards requests directly or through upstream HTTP proxies.",
	RunSummary:  "Start the proxy",
	Start:       start,
}

func main() {
	program.Main()
}
