# Proposal

## Why

On Windows, double-clicking `idpify.exe` opens a console window that belongs to IdPify alone. When IdPify stops with an error, most often because the folder has no `config.json`, Windows closes that window at once, so the user never sees the message and the program seems to vanish.

## What Changes

- When IdPify runs in a console window of its own (as when its executable is started from Explorer on Windows) and stops with an error, it prints that it stopped with an error and waits for Enter before it exits, so the message stays readable.
- Started from a terminal, or stopping without an error, it exits at once as today. On other systems nothing changes.
- The README's note about double-clicking says the window now stays open after an error.

Out of scope: a configuration wizard or creating `config.json` automatically, code signing, and any change to what is logged.

No change to `config.json`, the stored JSON formats, endpoints or cookies; existing setups keep working. Scripts and CI never see the pause: they start IdPify from a shell, whose console is shared.

Security-relevant surface: none; the process only reads a line from its own console before exiting.

## Capabilities

### New Capabilities

### Modified Capabilities
- `operation`: an error stays readable when IdPify was started in a window of its own.

## Impact

- `main.go`: the exit path asks whether the console is IdPify's own and pauses after an error.
- New `console_windows.go` / `console_other.go`: the Windows check (the console's process list, from `kernel32.dll` through the standard library's `syscall`), and `false` elsewhere.
- `README.md`: the sentence about double-clicking.
