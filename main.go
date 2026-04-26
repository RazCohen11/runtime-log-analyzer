package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	// Expect exactly one argument - the path to the log file
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run . <logfile>")
		os.Exit(1)
	}

	filePath := os.Args[1]

	file, err := os.Open(filePath)
	if err != nil {
		fmt.Printf("Failed to open file: %v\n", err)
		os.Exit(1)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)

	// Count how many valid events of each type we have seen
	eventCounts := map[string]int{
		"exec":            0,
		"file_open":       0,
		"network_connect": 0,
	}

	// Track per-process state for alert detection
	processes := make(map[int]*ProcessState)

	hadAlerts := false

	for scanner.Scan() {
		line := scanner.Text()

		event, err := parseLine(line)
		if err != nil {
			continue
		}

		eventCounts[event.Type]++
		if processEvent(event, processes) {
			hadAlerts = true
		}
	}

	// Check for any scanner-level errors after the loop
	err = scanner.Err()
	if err != nil {
		fmt.Printf("Failed while reading file: %v\n", err)
		os.Exit(1)
	}

	if hadAlerts {
		fmt.Println()
	}

	// Print final event counts
	fmt.Printf("exec: %d\n", eventCounts["exec"])
	fmt.Printf("file_open: %d\n", eventCounts["file_open"])
	fmt.Printf("network_connect: %d\n", eventCounts["network_connect"])
}
