# Runtime Log Analyzer

A lightweight log analysis tool that parses runtime event logs, validates supported events, detects suspicious process behavior, and prints event statistics.

## Features
- Parses runtime event logs line by line
- Supports the following event types:
  - `exec`
  - `file_open`
  - `network_connect`
- Detects suspicious behavior patterns for the same PID
- Handles malformed or invalid input safely
- Prints counts for valid events

## What it detects
- A shell process that later accesses a sensitive file
- A shell process that later performs network activity

## Build

From the project root directory, run the appropriate command for your OS:

Linux / macOS:
  go build -o runtime-log-analyzer .

Windows:
  go build -o runtime-log-analyzer.exe .

## Run

Run the program with a log file path as an argument:

Linux / macOS:
  go run . <log_file_path>

Example:
  go run . Logs/log1.txt

Or, after building:
  ./runtime-log-analyzer <log_file_path>

Example:
  ./runtime-log-analyzer Logs/log1.txt

Windows:
  go run . <log_file_path>

Example:
  go run . Logs\log1.txt

Or, after building:
  .\runtime-log-analyzer.exe <log_file_path>

Example:
  .\runtime-log-analyzer.exe Logs\log1.txt

## Short Design Explanation

The solution processes the log file in a single pass, reading it line by line with a scanner.

The implementation is split into three main parts:

- main.go
  Handles command-line arguments, opens the file, scans it line by line, counts valid events,
  and prints the final output.

- parser.go
  Parses each log line into key-value fields, validates supported event types, and checks that
  all required parameters exist and contain valid values.

- detector.go
  Maintains per-PID process state and checks the suspicious behavior rules.

For each valid event:
1. The event is parsed and validated
2. The event count is updated
3. The process state for that PID is updated
4. The suspicious behavior rules are checked

A separate state is stored for each PID, which allows the program to correctly handle interleaved
events from different processes while preserving chronological order.

Invalid or unsupported lines are skipped without terminating the program.