// Package winbrowser tests Windows Firefox with vpncell running in WSL2
// (W7, #117, DESIGN.md §17.10 and §17.12). The tests run ON Windows
// (test/lab/win11/browser-test.sh builds and runs them on lab-win11): they
// start the local lab and the profiles in the WSL2 distro through wsl.exe,
// drive Windows Firefox with geckodriver and the extension, and capture the
// network with pktmon. Only the test files, which are Windows-only, do
// anything; this file keeps the package buildable everywhere.
package winbrowser
