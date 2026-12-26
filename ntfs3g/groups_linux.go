package ntfs3g

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// runMount runs ntfs-3g so that it also mounts where it may not drop its groups.
//
// Once ntfs-3g has mounted as root it drops its supplementary groups, and gives
// the mount up when that fails. In a user namespace that an unprivileged user
// made, the kernel refuses setgroups(2) to everybody (user_namespaces(7)), so
// ntfs-3g could never mount there. There, and only there, a seccomp filter
// answers this one call with success. The groups ntfs-3g keeps are the caller's
// own, so it can do no more than the caller could.
func runMount(cmd *exec.Cmd) error {
	arch, known := auditArch()
	if !known || !setgroupsDenied() {
		return cmd.Run()
	}
	done := make(chan error, 1)
	go func() {
		// A child inherits the filter of the thread that forks it. This thread is
		// never unlocked: it ends with the goroutine, and no other code runs on it.
		runtime.LockOSThread()
		err := answerDropGroups(arch)
		if err == nil {
			err = cmd.Run()
		}
		done <- err
	}()
	return <-done
}

// setgroupsDenied reports whether this user namespace forbids setgroups(2).
func setgroupsDenied() bool {
	text, err := os.ReadFile("/proc/self/setgroups")
	return err == nil && string(bytes.TrimSpace(text)) == "deny"
}

// auditArch returns the kernel's number of the platform this binary runs on.
// Without one there is no filter, and ntfs-3g reports its own failure.
func auditArch() (arch uint32, known bool) {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64, true
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64, true
	}
	return 0, false
}

// answerDropGroups puts the filter on the calling thread. No new privileges is
// what lets an unprivileged thread do that, and ntfs-3g needs none.
func answerDropGroups(arch uint32) error {
	filter := dropGroupsFilter(arch)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no new privileges: %w", err)
	}
	//nolint:gosec // prctl(2) takes the program by its address
	_, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp filter: %w", errno)
	}
	return nil
}

// dropGroupsFilter lets every call pass but setgroups with an empty list, the
// call that drops all groups: that one is not made, and returns 0.
func dropGroupsFilter(arch uint32) []unix.SockFilter {
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	// goes on where the loaded value is this one, and skips that many steps where not
	expect := func(value uint32, skip uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: value, Jf: skip}
	}
	end := func(action uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: action}
	}
	// offsets in the kernel's struct seccomp_data
	const call, platform, firstArgument = 0, 4, 16
	return []unix.SockFilter{
		load(platform), expect(arch, 5),
		load(call), expect(unix.SYS_SETGROUPS, 3),
		load(firstArgument), expect(0, 1),
		end(unix.SECCOMP_RET_ERRNO), // with errno 0: success
		end(unix.SECCOMP_RET_ALLOW),
	}
}
