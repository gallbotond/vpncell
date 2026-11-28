//go:build !unix

package profile

import "os"

// statUID reports the owner as unknown on Windows, which has no Unix file
// owner. checkRootOnly then skips the root-owner check; it would not run
// anyway, because os.Getuid returns -1 there. How Windows checks who may
// write profile files is part of #69.
func statUID(os.FileInfo) (uid uint32, ok bool) {
	return 0, false
}
