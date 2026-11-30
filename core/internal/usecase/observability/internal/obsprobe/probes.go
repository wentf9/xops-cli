package obsprobe

import (
	"fmt"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
)

// IsValidDockerContainerName 按 Docker 官方白名单字符集（首字符字母数字，后续含 "_" "." "-"，长度 1..128）严格校验容器名。
func IsValidDockerContainerName(raw string) bool {
	if len(raw) == 0 || len(raw) > 128 || !isAlnumASCII(raw[0]) {
		return false
	}
	for i := 1; i < len(raw); i++ {
		if b := raw[i]; !isAlnumASCII(b) && b != '_' && b != '.' && b != '-' {
			return false
		}
	}
	return true
}

// FormatLogCommand 为经校验的日志目标构造全量 QuotePOSIX 转义的 tail / docker logs 采集命令（"--" 阻断参数注入）。
func FormatLogCommand(target LogTarget, tailN int, follow bool) (string, error) {
	switch target.Kind() {
	case LogTargetFile:
		q, err := execution.QuotePOSIX(target.FilePath().String())
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("tail -n %d %s-- %s", tailN, pickIf(follow, "-f ", ""), q), nil
	case LogTargetDocker:
		q, err := execution.QuotePOSIX(target.Container())
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("docker logs --tail %d %s-- %s", tailN, pickIf(follow, "-f ", ""), q), nil
	default:
		return "", ErrInvalidLogTarget
	}
}

// FormatMetricsProbeScript 构造纯 POSIX Bourne + awk 的 NDJSON 主机指标采集脚本，
// 使用 LC_ALL=C 保证小数点格式与 JSON 合法性，无 /proc 节点自动退化输出 0 值字段。
func FormatMetricsProbeScript(interval algebraic.Duration, maxSamples, topN int, sortBy ProcessSortBy) string {
	sortCol := pickIf(sortBy == ProcessSortMem, 4, 3)
	procSnippet := `PROCS=""`
	if topN > 0 {
		procSnippet = fmt.Sprintf(`PROCS=$(ps -eo pid=,user=,pcpu=,pmem=,comm= 2>/dev/null | sort -rn -k%d,%d 2>/dev/null | head -n %d | awk 'NF>=5&&$1+0>0{u=$2;c=$5;for(i=6;i<=NF;i++)c=c" "$i;gsub(/[[:cntrl:]]/,"",u);gsub(/\\/,"\\\\",u);gsub(/"/,"\\\"",u);gsub(/[[:cntrl:]]/,"",c);gsub(/\\/,"\\\\",c);gsub(/"/,"\\\"",c);printf "%%s{\"pid\":%%d,\"user\":\"%%s\",\"cpu_percent\":%%.2f,\"mem_percent\":%%.2f,\"command\":\"%%s\"}",(n++?",":""),$1+0,u,$3+0,$4+0,c}')`, sortCol, sortCol, topN)
	}
	sleepSec, fallbackSec := fmt.Sprintf("%.3f", interval.Std().Seconds()), max(int((interval.Std()+time.Second-1)/time.Second), 1)
	return fmt.Sprintf(`LC_ALL=C; export LC_ALL
xops_sample() {
  H=$(hostname 2>/dev/null || uname -n 2>/dev/null || printf 'unknown')
  CPU=$(awk '/^cpu /{t=0;for(i=2;i<=NF;i++)t+=$i;printf "%%.0f %%.0f",t,($5+0)+($6+0);exit}' /proc/stat 2>/dev/null || printf '0 0')
  LOAD=$(awk '{printf "%%.2f %%.2f %%.2f",$1+0,$2+0,$3+0;exit}' /proc/loadavg 2>/dev/null || printf '0 0 0')
  MEM=$(awk '/^MemTotal:/{t=$2*1024}/^MemAvailable:/{a=$2*1024;ha=1}/^MemFree:/{f=$2*1024}/^Buffers:/{b=$2*1024}/^Cached:/{c=$2*1024}END{if(!ha)a=f+b+c;u=(t>a)?t-a:0;printf "%%.0f %%.0f",u,t}' /proc/meminfo 2>/dev/null || printf '0 0')
  UP=$(awk '{printf "%%.3f",$1+0;exit}' /proc/uptime 2>/dev/null || printf '0')
  DISKS=$(df -P -k 2>/dev/null | awk 'NR>1&&NF>=6&&$2+0>0{m=$6;for(i=7;i<=NF;i++)m=m" "$i;gsub(/[[:cntrl:]]/,"",m);gsub(/\\/,"\\\\",m);gsub(/"/,"\\\"",m);t=$2*1024;u=$3*1024;p=(t>0)?u*100/t:0;printf "%%s{\"mount\":\"%%s\",\"used_bytes\":%%.0f,\"total_bytes\":%%.0f,\"used_percent\":%%.2f}",(n++?",":""),m,u,t,p}')
  %s
  H="$H" CPU="$CPU" LOAD="$LOAD" MEM="$MEM" UP="$UP" DISKS="$DISKS" PROCS="$PROCS" awk 'BEGIN{h=ENVIRON["H"];gsub(/[[:cntrl:]]/,"",h);gsub(/\\/,"\\\\",h);gsub(/"/,"\\\"",h);if(h=="")h="unknown";split(ENVIRON["CPU"],c," ");split(ENVIRON["LOAD"],l," ");split(ENVIRON["MEM"],m," ");printf "{\"hostname\":\"%%s\",\"cpu_total\":%%.0f,\"cpu_idle\":%%.0f,\"load_1\":%%.2f,\"load_5\":%%.2f,\"load_15\":%%.2f,\"mem_used_bytes\":%%.0f,\"mem_total_bytes\":%%.0f,\"uptime_sec\":%%.3f,\"disks\":[%%s],\"processes\":[%%s]}\n",h,c[1]+0,c[2]+0,l[1]+0,l[2]+0,l[3]+0,m[1]+0,m[2]+0,ENVIRON["UP"]+0,ENVIRON["DISKS"],ENVIRON["PROCS"]}'
}
i=0; while [ "$i" -lt %d ]; do xops_sample; i=$((i+1)); if [ "$i" -lt %d ]; then sleep %s 2>/dev/null || sleep %d; fi; done`,
		procSnippet, maxSamples, maxSamples, sleepSec, fallbackSec)
}
