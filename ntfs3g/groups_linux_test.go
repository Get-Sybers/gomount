package ntfs3g

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// childMode makes the test binary the process under the filter: it tries to
// drop all groups and to set one, and prints how each went.
const childMode = "NTFS3G_TEST_GROUPS_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childMode) == "" {
		os.Exit(m.Run())
	}
	fmt.Printf("drop %s, set %s\n", outcome(unix.Setgroups(nil)), outcome(unix.Setgroups([]int{os.Getgid()})))
}

func outcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, unix.EPERM):
		return "refused"
	}
	return err.Error()
}

// child runs the test binary in childMode, from a thread with the filter or not.
func child(filtered bool) (string, error) {
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		if filtered {
			runtime.LockOSThread() // as in runMount: the thread ends with the goroutine
			arch, known := auditArch()
			if !known {
				done <- result{err: errors.New("no filter for " + runtime.GOARCH)}
				return
			}
			if err := answerDropGroups(arch); err != nil {
				done <- result{err: err}
				return
			}
		}
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), childMode+"=1")
		out, err := cmd.CombinedOutput()
		done <- result{out, err}
	}()
	r := <-done
	return strings.TrimSpace(string(r.out)), r.err
}

// The filter answers the call that drops all groups, and no other: one that sets
// a group still reaches the kernel, which refuses it to an ordinary user. That
// ntfs-3g then mounts is test/mount-test.sh's to prove.
func TestFilterAnswersOnlyDropAllGroups(t *testing.T) {
	kernel := "refused"
	if os.Geteuid() == 0 {
		kernel = "ok"
	}
	for _, tc := range []struct {
		name     string
		filtered bool
		want     string
	}{
		{"without the filter", false, "drop " + kernel + ", set " + kernel},
		{"with the filter", true, "drop ok, set " + kernel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := child(tc.filtered)
			if err != nil {
				t.Fatalf("child: %v: %s", err, got)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
