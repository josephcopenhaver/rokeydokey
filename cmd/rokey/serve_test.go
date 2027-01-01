package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/josephcopenhaver/rokeydokey/internal/proto"
)

func (s *server) isStopping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopping
}

func (s *server) setClient(c *attachment) {
	s.mu.Lock()
	s.client = c
	s.mu.Unlock()
}

// recvCode waits up to d for the server to report an exit code.
func recvCode(t *testing.T, s *server, d time.Duration) int {
	t.Helper()
	select {
	case code := <-s.done:
		return code
	case <-time.After(d):
		t.Fatalf("server did not exit within %v", d)
		return 0
	}
}

// startTestProgram runs script under sh in the server's pty and waits until
// the script creates the file named by $1, so its traps are in place before
// the test signals it.
func startTestProgram(t *testing.T, s *server, script string) {
	t.Helper()
	ready := filepath.Join(t.TempDir(), "ready")
	s.bin = "/bin/sh"
	s.args = []string{"-c", script, "sh", ready}

	s.mu.Lock()
	err := s.start(proto.Hello{Term: "dumb", Size: proto.Size{Rows: 24, Cols: 80}})
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("start program: %v", err)
	}
	t.Cleanup(func() { s.signalProgram(syscall.SIGKILL) })

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("program never became ready")
		}
	}
}

func TestSIGUSR1IdleWithoutProgramExitsZero(t *testing.T) {
	s := &server{done: make(chan int, 1)}
	sigs := make(chan os.Signal, 1)
	go s.handleSignals(sigs, time.Second)

	sigs <- syscall.SIGUSR1
	if code := recvCode(t, s, 5*time.Second); code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if !s.isStopping() {
		t.Errorf("server not marked stopping")
	}
}

// TestSIGUSR1WithClientStaysUp checks that SIGUSR1 leaves a server with a
// connected client alone, and shuts it down once the client has left.
func TestSIGUSR1WithClientStaysUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{done: make(chan int, 1)}
		s.setClient(&attachment{})
		sigs := make(chan os.Signal, 1)
		go s.handleSignals(sigs, time.Second)

		sigs <- syscall.SIGUSR1
		sigs <- syscall.SIGUSR1
		synctest.Wait()
		select {
		case code := <-s.done:
			t.Fatalf("server exited with %d while a client was connected", code)
		default:
		}
		if s.isStopping() {
			t.Fatalf("server marked stopping while a client was connected")
		}

		s.setClient(nil)
		sigs <- syscall.SIGUSR1
		synctest.Wait()
		select {
		case code := <-s.done:
			if code != 0 {
				t.Errorf("exit code = %d, want 0", code)
			}
		default:
			t.Fatalf("server did not shut down after the client left")
		}
	})
}

// TestSIGUSR1IdleStopsProgram checks that an idle SIGUSR1 hands the program
// SIGTERM and the server exits with the program's own status.
func TestSIGUSR1IdleStopsProgram(t *testing.T) {
	s := &server{done: make(chan int, 1)}
	startTestProgram(t, s, `trap 'exit 7' TERM; : > "$1"; while :; do sleep 0.05; done`)
	sigs := make(chan os.Signal, 1)
	go s.handleSignals(sigs, 10*time.Second)

	sigs <- syscall.SIGUSR1
	if code := recvCode(t, s, 5*time.Second); code != 7 {
		t.Errorf("exit code = %d, want the program's 7", code)
	}
}

// TestSIGUSR1NeverEscalates checks that a repeated SIGUSR1 does not kill a
// program that is slow to exit, while SIGINT still does.
func TestSIGUSR1NeverEscalates(t *testing.T) {
	s := &server{done: make(chan int, 1)}
	startTestProgram(t, s, `trap '' TERM; : > "$1"; while :; do sleep 0.05; done`)
	sigs := make(chan os.Signal, 1)
	go s.handleSignals(sigs, time.Minute)

	sigs <- syscall.SIGUSR1
	sigs <- syscall.SIGUSR1
	select {
	case code := <-s.done:
		t.Fatalf("program ended (status %d) after a repeated SIGUSR1", code)
	case <-time.After(300 * time.Millisecond):
	}

	sigs <- syscall.SIGINT
	if code := recvCode(t, s, 5*time.Second); code != -1 {
		t.Errorf("exit code = %d, want -1 (killed)", code)
	}
}
