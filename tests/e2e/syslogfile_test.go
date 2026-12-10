package e2e

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// EnvSyslog names a readable syslog file for hosts without journald (e.g. /var/log/messages
// or /var/log/news/news.notice).
const EnvSyslog = "INN_E2E_SYSLOG"

type syslogLine struct {
	raw   string
	ident string
	pid   int
	msg   string
}

var syslogTag = regexp.MustCompile(`^([A-Za-z0-9_.-]+)(?:\[([0-9]+)\])?:$`)

func parseSyslogLine(line string) (syslogLine, bool) {
	rest := line
	for {
		var field string
		var found bool
		field, rest, found = strings.Cut(strings.TrimLeft(rest, " "), " ")
		if m := syslogTag.FindStringSubmatch(field); m != nil {
			pid, _ := strconv.Atoi(m[2])
			return syslogLine{raw: line, ident: m[1], pid: pid, msg: rest}, true
		}
		if !found {
			return syslogLine{}, false
		}
	}
}

func syslogFileSize(path string) (int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func readSyslogFile(path string, offset int64) ([]syslogLine, error) {
	rawLines, err := readRawSince(path, offset)
	if err != nil {
		return nil, err
	}
	var lines []syslogLine
	for _, raw := range rawLines {
		if l, ok := parseSyslogLine(raw); ok {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// readRawSince reads lines appended to path since offset, capped to 2 MiB to bound memory.
func readRawSince(path string, offset int64) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() < offset {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	const maxRead = 2 << 20
	sc := bufio.NewScanner(io.LimitReader(f, maxRead))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var out []string
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

// trySyslog returns innd syslog messages logged since s.start if syslog/journalctl is readable.
// When neither INN_E2E_SYSLOG nor journalctl is readable, ok is false (non-fatal: log/news
// and ctlinnd mode still provide authoritative verification).
func (s *Site) trySyslog() ([]string, bool) {
	if s.syslogFile != "" {
		if s.syslogErr != nil {
			return nil, false
		}
		pid := s.Proc.Pid()
		lines, err := readSyslogFile(s.syslogFile, s.syslogOffset)
		if err != nil {
			return nil, false
		}
		var out []string
		for _, l := range lines {
			if l.ident == "innd" && (l.pid == 0 || l.pid == pid) {
				out = append(out, l.msg)
			}
		}
		return out, len(out) > 0
	}
	jc, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, jc, "-q", "--no-pager", "-o", "cat",
		"--since", "@"+strconv.FormatInt(s.start.Unix()-1, 10),
		"_PID="+strconv.Itoa(s.Proc.Pid()))
	buf := &limitedBuffer{limit: maxCmdOutput}
	cmd.Stdout = buf
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	text := strings.TrimRight(buf.String(), "\n")
	if text == "" {
		return nil, false
	}
	return strings.Split(text, "\n"), true
}
