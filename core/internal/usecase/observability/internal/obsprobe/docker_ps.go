package obsprobe

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	// DefaultDockerPSMaxContainers 为 ListDockerContainers 默认返回容器数上限。
	DefaultDockerPSMaxContainers = 256
	// MaxAllowedDockerPSContainers 为 ListDockerContainers 允许配置的硬上限。
	MaxAllowedDockerPSContainers = 1024
	// DefaultDockerPSMaxBytes 为 ListDockerContainers stdout/stderr 采集硬上限（2 MiB）。
	DefaultDockerPSMaxBytes = 2 << 20
	maxDockerFieldBytes     = 512
)

// DockerContainerSummary 描述经严格白名单校验后的单条只读远端 Docker 容器摘要（零明文、支持 JSON v2 往返）。
type DockerContainerSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	Status string `json:"status"`
}

// FormatDockerPSCommand 返回严格只读、使用制表符定界的 docker ps 格式化查询命令（零 /var/log 扫描、零用户拼接）。
func FormatDockerPSCommand(includeStopped bool) string {
	if includeStopped {
		return "docker ps -a --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'"
	}
	return "docker ps --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'"
}

// ParseDockerPSOutput 解析 docker ps 制表符输出，严格按容器 ID 与 IsValidDockerContainerName 白名单校验每行：
// 任何格式异常、非法容器名或潜在 Shell/控制字符注入行一律过滤并计入 filtered；
// 按容器名保序去重，并受 maxContainers 上限截断保护。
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
