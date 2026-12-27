// Goroutines, preemption, garbage collection, faults, signals, children, and the network.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

func check(ok bool, what string, more ...any) {
	if !ok {
		fmt.Println("FAILED", what, more)
		os.Exit(1)
	}
}

func fault() (err any) {
	defer func() { err = recover() }()
	var p *struct{ x [4]int }
	return p.x[2]
}

func main() {
	if len(os.Args) > 1 {
		in, _ := io.ReadAll(os.Stdin)
		fmt.Printf("%s-%s", in, os.Args[1])
		os.Exit(9)
	}
	check(runtime.GOOS == "darwin", "system")

	// Loops without calls only stop for the collector if signals can interrupt them.
	stop := false
	for i := 0; i < runtime.GOMAXPROCS(0); i++ {
		go func() {
			for n := 0; !stop; n++ {
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	for i := 0; i < 5; i++ {
		runtime.GC()
	}
	stop = true

	var wg sync.WaitGroup
	sum, c := 0, make(chan int)
	for i := 1; i <= 1000; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); b := make([]byte, 10000); b[i] = 1; c <- i }(i)
	}
	go func() { wg.Wait(); close(c) }()
	for v := range c {
		sum += v
	}
	check(sum == 500500, "goroutines", sum)

	e, _ := fault().(error)
	check(e != nil && strings.Contains(e.Error(), "nil pointer"), "fault", e)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	syscall.Kill(os.Getpid(), syscall.SIGUSR1)
	select {
	case <-sig:
	case <-time.After(10 * time.Second):
		check(false, "signal")
	}

	self, err := os.Executable()
	check(err == nil, "executable", err)
	cmd := exec.Command(self, "b")
	cmd.Stdin = strings.NewReader("a")
	out, err := cmd.Output()
	check(string(out) == "a-b" && cmd.ProcessState.ExitCode() == 9, "child", string(out), err)

	log.SetOutput(io.Discard) // the server reports the refusal below
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	}))
	big := strings.Repeat("x", 1<<20)
	r, err := srv.Client().Post(srv.URL, "text/plain", strings.NewReader(big))
	check(err == nil, "https", err)
	body, _ := io.ReadAll(r.Body)
	check(string(body) == big, "https body", len(body))
	// Nobody vouches for that server, so the ordinary client must refuse it.
	_, err = (&http.Client{Transport: &http.Transport{}}).Get(srv.URL)
	check(err != nil && strings.Contains(err.Error(), "certificate"), "unknown certificate", err)

	ifs, err := net.Interfaces()
	check(err == nil && len(ifs) > 0, "interfaces", err)
	host, err := os.Hostname()
	check(err == nil && host != "", "hostname", err)
	fmt.Println("ok")
}
