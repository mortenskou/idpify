# Tasks

## 1. Pause after an error

- [x] 1.1 Write `TestExitPauseOwnWindowError` (Spec: operation / Error in a window of its own), `TestExitPauseTerminal` (Spec: operation / Error in a terminal) and `TestExitPauseNoError` (Spec: operation / Stopping without an error in a window of its own); see them fail because `exitPause` does not exist
- [x] 1.2 Add `exitPause` and call it from `main`

## 2. Windows detection

- [x] 2.1 Add `ownConsole` for Windows (`GetConsoleProcessList` through `syscall`) and for other systems (`false`); check with `GOOS=windows go vet .` and `GOOS=darwin go vet .`

## 3. Docs

- [x] 3.1 Update the README's sentence about double-clicking `idpify.exe` and the troubleshooting entry

## 4. Verification

- [x] 4.1 Run `make check` and `sh tools/spectrace.sh`
- [ ] 4.2 Build `idpify.exe` for Windows and have the owner double-click it, without and with `config.json`
