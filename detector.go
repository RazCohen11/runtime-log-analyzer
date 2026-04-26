package main

import "fmt"

// ProcessState tracks what we know about a process so far
type ProcessState struct {
	ExecutedBash bool
	AlertedRule1 bool
	AlertedRule2 bool
}

// processEvent updates the state of a process and fires alerts if rules are met
func processEvent(event *Event, processes map[int]*ProcessState) bool {
	// If this is the first time we see this PID, initialize its state
	state, keyExists := processes[event.PID]
	if !keyExists {
		state = &ProcessState{}
		processes[event.PID] = state
	}

	alertPrinted := false

	// Track whether this process ever executed /bin/bash
	if event.Type == "exec" && event.Path == "/bin/bash" {
		state.ExecutedBash = true
		return false
	}

	// All rules below require /bin/bash to have been executed first
	if !state.ExecutedBash {
		return false
	}

	// Rule 1: /bin/bash followed by opening /etc/shadow
	if event.Type == "file_open" && event.Path == "/etc/shadow" && !state.AlertedRule1 {
		fmt.Printf("ALERT pid=%d rule=shell_sensitive_file_access\n", event.PID)
		state.AlertedRule1 = true
		alertPrinted = true
	}

	// Rule 2: /bin/bash followed by any network connection
	if event.Type == "network_connect" && !state.AlertedRule2 {
		fmt.Printf("ALERT pid=%d rule=shell_network_activity\n", event.PID)
		state.AlertedRule2 = true
		alertPrinted = true
	}

	return alertPrinted
}
