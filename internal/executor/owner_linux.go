package executor

import (
	"os"
	"syscall"
)

func copyOwner(st os.FileInfo, f *os.File) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(s.Uid), int(s.Gid))
	}
}
