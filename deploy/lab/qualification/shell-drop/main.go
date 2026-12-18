// Command shell-drop is installed as the lab template's /bin/bash entrypoint.
// Cube's envd control daemon must run as root, while untrusted factory commands
// must execute as the template's non-root UID. This wrapper drops to UID/GID
// 1000 before executing the real shell and all user commands beneath it.
package main

import (
	"fmt"
	"os"
	"syscall"
)

const (
	labUID   = 1000
	labGID   = 1000
	realBash = "/usr/bin/bash.real"
)

func main() {
	if os.Geteuid() == 0 {
		if err := syscall.Setgroups([]int{labGID}); err != nil {
			fail(err)
		}
		if err := syscall.Setgid(labGID); err != nil {
			fail(err)
		}
		if err := syscall.Setuid(labUID); err != nil {
			fail(err)
		}
	}
	argv := append([]string{"/bin/bash"}, os.Args[1:]...)
	if err := syscall.Exec(realBash, argv, os.Environ()); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "esf shell-drop:", err)
	os.Exit(126)
}
