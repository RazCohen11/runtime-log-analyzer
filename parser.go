package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Event holds all parsed fields from a single log line
type Event struct {
	Time string
	Type string
	PID  int
	Path string
	Dst  string
	Port int
	Raw  string
}

// parseLine parses a single log line and returns an Event if valid, or an error if not
func parseLine(line string) (*Event, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, fmt.Errorf("empty line")
	}

	// Split the line into tokens and build a key-value map
	parts := strings.Fields(line)
	fields := make(map[string]string)

	for _, part := range parts {
		keyValue := strings.SplitN(part, "=", 2)
		if len(keyValue) != 2 {
			return nil, fmt.Errorf("malformed token: %s", part)
		}

		key := keyValue[0]
		value := keyValue[1]

		if key == "" || value == "" {
			return nil, fmt.Errorf("invalid key or value in token: %s", part)
		}

		fields[key] = value
	}

	// Both event type and pid are required for every event
	eventType, keyExists := fields["event"]
	if !keyExists {
		return nil, fmt.Errorf("missing event field")
	}

	pidStr, keyExists := fields["pid"]
	if !keyExists {
		return nil, fmt.Errorf("missing pid field")
	}

	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return nil, fmt.Errorf("invalid pid: %s", pidStr)
	}

	timeVal := fields["time"]

	switch eventType {
	case "exec":
		path, keyExists := fields["path"]
		if !keyExists || path == "" {
			return nil, fmt.Errorf("missing path for exec")
		}

		return &Event{
			Time: timeVal,
			Type: eventType,
			PID:  pid,
			Path: path,
			Raw:  line,
		}, nil

	case "file_open":
		path, keyExists := fields["path"]
		if !keyExists || path == "" {
			return nil, fmt.Errorf("missing path for file_open")
		}

		return &Event{
			Time: timeVal,
			Type: eventType,
			PID:  pid,
			Path: path,
			Raw:  line,
		}, nil

	case "network_connect":
		dst, keyExists := fields["dst"]
		if !keyExists || dst == "" {
			return nil, fmt.Errorf("missing dst for network_connect")
		}

		portStr, keyExists := fields["port"]
		if !keyExists || portStr == "" {
			return nil, fmt.Errorf("missing port for network_connect")
		}

		// Valid port range is 0-65535
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return nil, fmt.Errorf("invalid port: %s", portStr)
		}

		return &Event{
			Time: timeVal,
			Type: eventType,
			PID:  pid,
			Dst:  dst,
			Port: port,
			Raw:  line,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported event type: %s", eventType)
	}
}
