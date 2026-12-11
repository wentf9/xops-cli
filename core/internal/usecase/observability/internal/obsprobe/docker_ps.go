package obsprobe

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	DefaultDockerPSMaxContainers = 256
	MaxAllowedDockerPSContainers = 1024
	DefaultDockerPSMaxBytes      = 2 << 20
	maxDockerFieldBytes          = 512
)

type DockerContainerSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	Status string `json:"status"`
}

func FormatDockerPSCommand(includeStopped bool) string {
	if includeStopped {
		return "docker ps -a --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'"
	}
	return "docker ps --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'"
}

func ParseDockerPSOutput(raw []byte, maxContainers int) (containers []DockerContainerSummary, filtered int, truncated bool) {
	if maxContainers <= 0 {
		maxContainers = DefaultDockerPSMaxContainers
	}
	seenNames := make(map[string]bool)
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		trimmed := strings.TrimSuffix(string(line), "\r")
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		item, ok := parseDockerPSLine(trimmed)
		if !ok {
			filtered++
			continue
		}
		if seenNames[item.Name] {
			continue
		}
		if len(containers) >= maxContainers {
			truncated = true
			break
		}
		seenNames[item.Name] = true
		containers = append(containers, item)
	}
	return containers, filtered, truncated
}

func parseDockerPSLine(line string) (DockerContainerSummary, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) != 4 {
		return DockerContainerSummary{}, false
	}
	id := strings.TrimSpace(parts[0])
	name := strings.TrimSpace(parts[1])
	image := sanitizeDockerField(parts[2])
	status := sanitizeDockerField(parts[3])
	if !isValidDockerContainerID(id) || !IsValidDockerContainerName(name) || image == "" {
		return DockerContainerSummary{}, false
	}
	return DockerContainerSummary{ID: id, Name: name, Image: image, Status: status}, true
}

func isValidDockerContainerID(raw string) bool {
	if len(raw) == 0 || len(raw) > 128 {
		return false
	}
	for i := range len(raw) {
		b := raw[i]
		isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func sanitizeDockerField(raw string) string {
	clean := strings.TrimSpace(security.SanitizePromptText(raw))
	if len(clean) > maxDockerFieldBytes {
		n := maxDockerFieldBytes
		for n > 0 && !utf8.RuneStart(clean[n]) {
			n--
		}
		clean = clean[:n]
	}
	return clean
}
