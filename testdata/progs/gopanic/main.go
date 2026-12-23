// A nil dereference in Go: the runtime turns the SIGSEGV into a panic and
// exits with status 2, so faultline sees an exit, not a crash.

package main

import (
	"fmt"
	"os"
	"sync"
)

type config struct{ port *int }

func load(path string) *config {
	if _, err := os.ReadFile(path); err != nil {
		return &config{} // port left nil
	}
	p := 80
	return &config{&p}
}

func main() {
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); os.Stat("/etc/hostname") }()
	}
	wg.Wait()
	c := load("/nonexistent/app.toml")
	fmt.Println("port", *c.port)
}
