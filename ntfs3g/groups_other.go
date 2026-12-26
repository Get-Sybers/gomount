//go:build !linux

package ntfs3g

import "os/exec"

// runMount runs ntfs-3g. Only Linux has the user namespaces that need more.
func runMount(cmd *exec.Cmd) error { return cmd.Run() }
