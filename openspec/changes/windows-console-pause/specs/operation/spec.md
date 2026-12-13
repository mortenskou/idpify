# Spec Delta

## ADDED Requirements

### Requirement: An error stays readable in a window of its own
When IdPify runs in a console window that no other process shares, as when its executable is started from Explorer on Windows, and it stops with an error, it SHALL print, after the error, that it stopped with an error and that Enter closes the window, and SHALL exit with the error's exit code only after a line or the end of input is read. Started from a terminal whose console other processes share, or stopping without an error, it MUST exit at once without reading any input.

#### Scenario: Error in a window of its own
- **GIVEN** IdPify running in a console window of its own, in a folder without `config.json`
- **WHEN** it stops with the configuration error
- **THEN** it prints the error and "Press Enter to close this window", reads one line, and only then exits with code 1

#### Scenario: Error in a terminal
- **GIVEN** IdPify started from a terminal that other processes share, in a folder without `config.json`
- **WHEN** it stops with the configuration error
- **THEN** it exits with code 1 at once and reads no input

#### Scenario: Stopping without an error in a window of its own
- **GIVEN** IdPify running in a console window of its own
- **WHEN** it stops without an error (exit code 0)
- **THEN** it exits at once and reads no input
