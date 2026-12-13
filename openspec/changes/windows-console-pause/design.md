# Design

## Context

`main` calls `run` and passes its exit code to `os.Exit`. A Windows console window closes when the last process attached to it ends. Started from Explorer, IdPify is that last (and only) process; started from PowerShell or `cmd`, the shell shares the console and keeps the window.

## Decisions

- **Detect a console of its own with `GetConsoleProcessList`.** On Windows, `kernel32.dll`'s `GetConsoleProcessList` returns how many processes share the console; 1 means IdPify is alone, as when started from Explorer. It is called through `syscall.NewLazyDLL`, so no module is added. Without a console, or when the call fails, the answer is "not its own", so IdPify never waits unexpectedly. On other systems the answer is always "not its own" (`console_other.go`, build tag `!windows`).
- **The pause is a small function with injected inputs.** `exitPause(code int, ownConsole bool, in io.Reader, out io.Writer)` prints the message and reads one line only when `code != 0 && ownConsole`; `main` passes the real values. This keeps the behaviour testable on every system.
- **Only errors pause.** A normal stop (Ctrl+C, the window's close button, `-version`) closes the window as before.

## Test strategy

- The three scenarios: unit tests of `exitPause` in the root package with a reader that records whether it was read and a writer for the output (`TestExitPauseOwnWindowError`, `TestExitPauseTerminal`, `TestExitPauseNoError`). First failing test: `TestExitPauseOwnWindowError` (no `exitPause` yet).
- The Windows detection: compiled and vetted with `GOOS=windows go vet .` here; it cannot run on this machine, so the owner double-clicks the built `idpify.exe` (with and without `config.json`) on Windows before the change is released.
