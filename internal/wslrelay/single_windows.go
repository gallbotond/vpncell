package wslrelay

import "golang.org/x/sys/windows"

// SingleInstance takes a named lock for the current user's session and
// reports whether this process is the only one holding it. The lock goes
// away with the process.
func SingleInstance(name string) (release func(), ok bool) {
	h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(`Local\`+name))
	if err != nil || h == 0 {
		return func() {}, err == nil // no mutex but no error: carry on
	}
	if windows.GetLastError() == windows.ERROR_ALREADY_EXISTS {
		windows.CloseHandle(h)
		return func() {}, false
	}
	return func() { windows.CloseHandle(h) }, true
}
