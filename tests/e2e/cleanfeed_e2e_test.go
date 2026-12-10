package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// quietBaseConfig disables unrelated heuristics/EMP filters so each test isolates its target
// rule cleanly while still running the real cleanfeed inside innd.
var quietBaseConfig = []string{
	"policy_enabled => 0",
	"long_line_mode => 'off'",
	"malformed_encoding_check => 0",
	"binary_byte_profile_enabled => 0",
	"path_sanity_enabled => 0",
	"anomaly_rate_enabled => 0",
	"block_late_cancels => 0",
	"do_md5 => 0",
	"do_phl => 0",
	"do_phn => 0",
	"do_phr => 0",
	"do_fsl => 0",
	"do_scoring_filter => 0",
}

func withConfig(extra ...string) []string {
	out := make([]string, 0, len(quietBaseConfig)+len(extra))
	out = append(out, quietBaseConfig...)
	return append(out, extra...)
}

// TestBaselinePGPAndSMIME verifies the shared 282bf3d baseline: PGP/MIME and S/MIME signed
// text articles in a text group are accepted rather than rejected as misplaced binaries.
func TestBaselinePGPAndSMIME(t *testing.T) {
	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig("block_binaries => 1", "detect_mime_binaries => 1"),
	})

	t.Run("pgpmime_signed", func(t *testing.T) {
		id := msgID(t)
		s.AssertAccepted(t, id, loadFixture(t, "pgpmime_signed.art", id))
	})
	t.Run("smime_signed", func(t *testing.T) {
		id := msgID(t)
		s.AssertAccepted(t, id, loadFixture(t, "smime_signed.art", id))
	})

	s.AssertFilterHealthy(t)
}

// TestTrustedBypass verifies fix/cf-trusted-bypass (finding #3): a Trusted_From article that
// bypasses emp.md5 under trusted_bypass_scoring => 1 still runs Bad_Body when
// trusted_bypass_content => 0, and a clean bypassed article increments accepted metrics.
func TestTrustedBypass(t *testing.T) {
	requireFix(t, "fix/cf-trusted-bypass")

	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"do_md5 => 1",
			"MD5RateCutoff => 0",
			"MD5RateCeiling => 10",
			"MD5RateBaseInterval => 7200",
			"trusted_bypass_scoring => 1",
			"trusted_bypass_content => 0",
			"metrics_enabled => 1",
			"stats_interval => 1",
		),
		ExternalFiles: map[string]string{
			"trusted_from": `\btrusted@example\.invalid\b` + "\n",
			"bad_body":     "forbidden-payload-token\n",
		},
	})

	t.Run("emp_bypass_still_enforces_bad_body", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "trusted_emp_badbody.art", id), "CF-BAD-BODY")
	})

	t.Run("emp_bypass_clean_increments_accepted", func(t *testing.T) {
		id := msgID(t)
		s.AssertAccepted(t, id, loadFixture(t, "trusted_emp_clean.art", id))
	})

	// Wait past stats_interval => 1 so the sentinel feed in AssertFilterHealthy triggers
	// writestats() before rejecting the sentinel and stopping innd, flushing accepted=1 to disk.
	time.Sleep(2100 * time.Millisecond)
	s.AssertFilterHealthy(t)

	statusBytes, err := os.ReadFile(s.MetricsStatus)
	if err != nil {
		t.Fatalf("read metrics status %s: %v", s.MetricsStatus, err)
	}
	if !hasMetricLine(string(statusBytes), "accepted=1") {
		t.Errorf("metrics status lacks accepted=1 after clean trusted bypass:\n%s", string(statusBytes))
	}
}

// TestSupersedesSource verifies fix/cf-supersedes-source (finding #4): distinct IPv4 posting
// hosts do not collide on a shared "..." bucket, and digit-only IPv6 hosts are counted.
func TestSupersedesSource(t *testing.T) {
	requireFix(t, "fix/cf-supersedes-source")

	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"do_supersedes_filter => 1",
			"supersedes_mode => 'reject'",
			"supersedes_window => 900",
			"supersedes_ceiling => 20",
			"supersedes_max_unmoderated => 2",
			"supersedes_max_unknown_active => 2",
		),
	})

	feedSup := func(t *testing.T, host string, seq int) (string, string) {
		t.Helper()
		id := msgID(t)
		art := buildArticle(id, "comp.misc", fmt.Sprintf("Supersedes %s #%d", host, seq),
			[]string{
				"Supersedes: <superseded-target@example.invalid>",
				"NNTP-Posting-Host: " + host,
			},
			fmt.Sprintf("Replacement text %d.\r\n", seq),
		)
		return id, art
	}

	t.Run("distinct_ipv4_hosts_do_not_collide", func(t *testing.T) {
		for _, host := range []string{"192.0.2.10", "192.0.2.11", "198.51.100.20"} {
			for i := 1; i <= 2; i++ {
				id, art := feedSup(t, host, i)
				s.AssertAccepted(t, id, art)
			}
		}
		id, art := feedSup(t, "192.0.2.10", 3)
		s.AssertRejected(t, id, art, "CF-SUPERSEDES")
	})

	t.Run("digit_only_ipv6_host_is_counted", func(t *testing.T) {
		const ipv6 = "2001:470:1:2::3"
		for i := 1; i <= 2; i++ {
			id, art := feedSup(t, ipv6, i)
			s.AssertAccepted(t, id, art)
		}
		id, art := feedSup(t, ipv6, 3)
		s.AssertRejected(t, id, art, "CF-SUPERSEDES")
	})

	s.AssertFilterHealthy(t)
}

// TestHeaderLineBody verifies fix/cf-header-line-body (finding #1) plus the shared check that
// a real 20 KiB header line is rejected with CF-HEADER-LINE-LONG.
func TestHeaderLineBody(t *testing.T) {
	t.Run("header_20k_and_body_20k", func(t *testing.T) {
		s := NewSite(t, SiteOptions{
			LocalConfig: withConfig(
				"long_line_mode => 'reject'",
				"max_header_line_bytes => 16384",
				"max_body_line_bytes => 1048576",
			),
		})

		// Shared check: Keywords is a standard ARTheaders entry passed in %hdr by stock inn2.
		t.Run("header_20k_rejected", func(t *testing.T) {
			id := msgID(t)
			longHdr := "Keywords: " + strings.Repeat("k", 20480)
			s.AssertRejected(t, id,
				buildArticle(id, "comp.misc", "20 KiB header line", []string{longHdr}, "Short body.\r\n"),
				"CF-HEADER-LINE-LONG")
		})

		// Fix-specific check: 20 KiB body line must not trigger structure.header_line.
		t.Run("body_20k_accepted", func(t *testing.T) {
			requireFix(t, "fix/cf-header-line-body")
			id := msgID(t)
			longBody := strings.Repeat("a", 20480) + "\r\n"
			s.AssertAccepted(t, id, buildArticle(id, "comp.misc", "20 KiB body line", nil, longBody))
		})

		s.AssertFilterHealthy(t)
	})

	t.Run("body_exceeds_body_limit_rejected", func(t *testing.T) {
		requireFix(t, "fix/cf-header-line-body")

		s := NewSite(t, SiteOptions{
			LocalConfig: withConfig(
				"long_line_mode => 'reject'",
				"max_header_line_bytes => 16384",
				"max_body_line_bytes => 10000",
			),
		})

		id := msgID(t)
		longBody := strings.Repeat("b", 20480) + "\r\n"
		s.AssertRejected(t, id,
			buildArticle(id, "comp.misc", "20 KiB body over 10k body limit", nil, longBody),
			"CF-BODY-LINE-LONG")

		s.AssertFilterHealthy(t)
	})
}

// TestByteProfileTextOnly verifies fix/cf-byte-profile-text-only (finding #2): under
// binary_byte_profile_scope => 'text-only', each article is judged on its own groups with no
// stale %gr carryover from the previous article.
func TestByteProfileTextOnly(t *testing.T) {
	requireFix(t, "fix/cf-byte-profile-text-only")

	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"binary_byte_profile_enabled => 1",
			"binary_byte_profile_scope => 'text-only'",
			"binary_byte_profile_mode => 'reject'",
			"binary_ratio_min_bytes => 10",
			"binary_ratio_scan_bytes => 100",
			"binary_nonprintable_ratio_percent => 10",
		),
	})

	// Use non-NUL control byte 0x01 (counted by tr/\x00-\x08\x0b\x0c\x0e-\x1f\x7f//) so innd's
	// wire parser passes the body intact to filter_art().
	opaque := strings.Repeat("\x01", 30) + strings.Repeat("a", 30) + "\r\n"

	t.Run("binary_group_then_text_group", func(t *testing.T) {
		id1 := msgID(t)
		s.AssertAccepted(t, id1, buildArticle(id1, "alt.binaries.misc", "Binary group opaque", nil, opaque))

		id2 := msgID(t)
		s.AssertRejected(t, id2, buildArticle(id2, "comp.misc", "Text group opaque after binary", nil, opaque),
			"CF-BINARY-BYTE-PROFILE")
	})

	t.Run("text_group_then_binary_group", func(t *testing.T) {
		id1 := msgID(t)
		s.AssertAccepted(t, id1, buildArticle(id1, "comp.misc", "Ordinary text", nil, "Plain discussion text.\r\n"))

		id2 := msgID(t)
		s.AssertAccepted(t, id2, buildArticle(id2, "alt.binaries.misc", "Binary group opaque after text", nil, opaque))
	})

	t.Run("mixed_crosspost_and_bad_bin", func(t *testing.T) {
		id1 := msgID(t)
		s.AssertRejected(t, id1, buildArticle(id1, "alt.binaries.misc,comp.misc", "Mixed crosspost", nil, opaque),
			"CF-BINARY-BYTE-PROFILE")

		id2 := msgID(t)
		s.AssertRejected(t, id2, buildArticle(id2, "alt.binaries.misc.d", "bad_bin group", nil, opaque),
			"CF-BINARY-BYTE-PROFILE")
	})

	s.AssertFilterHealthy(t)
}

// TestMimeAttachment runs the shared omitted-Content-Type and hostile/malformed MIME checks
// on every branch (catching round-0 findings X6/X7 on fix/cf-mime-attachment until fixed),
// and gates the benign text-attachment checks on fix/cf-mime-attachment.
func TestMimeAttachment(t *testing.T) {
	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"block_binaries => 1",
			"detect_mime_binaries => 1",
		),
	})

	t.Run("b64_text_plus_7bit_patch", func(t *testing.T) {
		requireFix(t, "fix/cf-mime-attachment")
		id := msgID(t)
		s.AssertAccepted(t, id, loadFixture(t, "mime_b64_text_plus_7bit_patch.art", id))
	})

	t.Run("b64_text_attachment", func(t *testing.T) {
		requireFix(t, "fix/cf-mime-attachment")
		id := msgID(t)
		s.AssertAccepted(t, id, loadFixture(t, "mime_b64_text_attachment.art", id))
	})

	// Shared checks: must reject on base 282bf3d and every fix branch.
	t.Run("omitted_ct_b64_attachment", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "mime_omitted_ct_b64.art", id), "CF-BINARY-MIME")
	})

	// Hostile/malformed MIME cases (round-0 findings X6/X7): rejected on 282bf3d,
	// fail on the initial fix/cf-mime-attachment commit until folded headers and stray "--x"
	// lines inside part headers are handled.
	t.Run("hostile_folded_content_disposition", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "mime_folded_cd_omitted_ct.art", id), "CF-BINARY-MIME")
	})

	t.Run("hostile_folded_content_transfer_encoding", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "mime_folded_cte_omitted_ct.art", id), "CF-BINARY-MIME")
	})

	t.Run("hostile_stray_dash_in_headers", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "mime_stray_dash_in_headers.art", id), "CF-BINARY-MIME")
	})

	s.AssertFilterHealthy(t)
}

// TestURLGate verifies fix/cf-url-gate (finding #9): a banned URL past 16 KiB (inside
// external_regex_body_bytes => 65536) triggers bad_url and bad_url_central scoring.
func TestURLGate(t *testing.T) {
	requireFix(t, "fix/cf-url-gate")

	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"do_scoring_filter => 1",
			"bad_url_score => 8",
			"body_preview_bytes => 16384",
			"external_regex_body_bytes => 65536",
		),
		ExternalFiles: map[string]string{
			"bad_url":         `spam-late\.invalid` + "\n",
			"bad_url_central": `central-late\.invalid` + "\n",
		},
	})

	// 460 * 44 = 20,240 bytes of clean padding (> 16,384, < 65,536).
	padding := strings.Repeat("Ordinary discussion text line for padding.\r\n", 460)

	t.Run("bad_url_at_20k", func(t *testing.T) {
		id := msgID(t)
		body := padding + "Visit https://spam-late.invalid/offer today.\r\n"
		s.AssertRejected(t, id, buildArticle(id, "comp.misc", "Late bad_url", nil, body), "CF-SCORING")
	})

	t.Run("bad_url_central_at_20k", func(t *testing.T) {
		id := msgID(t)
		body := padding + "Visit https://central-late.invalid/offer today.\r\n"
		s.AssertRejected(t, id, buildArticle(id, "comp.misc", "Late bad_url_central", nil, body), "CF-SCORING")
	})

	t.Run("clean_url_at_20k", func(t *testing.T) {
		id := msgID(t)
		body := padding + "Visit https://benign.invalid/info today.\r\n"
		s.AssertAccepted(t, id, buildArticle(id, "comp.misc", "Late benign URL", nil, body))
	})

	s.AssertFilterHealthy(t)
}

// TestCounterCap verifies fix/cf-counter-cap (finding #10): once policy_max_peer_counters or
// policy_max_hierarchy_counters is reached, existing counters keep incrementing while new keys
// are not added.
func TestCounterCap(t *testing.T) {
	requireFix(t, "fix/cf-counter-cap")

	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"metrics_enabled => 1",
			"metrics_by_peer => 1",
			"metrics_by_hierarchy => 1",
			"policy_max_peer_counters => 2",
			"policy_max_hierarchy_counters => 2",
			"stats_interval => 1",
		),
	})

	feedPeerGroup := func(peer, group, subj string) {
		t.Helper()
		id := msgID(t)
		art := buildCustomArticle([]string{
			"Path: " + peer + "!not-for-mail",
			"From: E2E Tester <tester@example.invalid>",
			"Newsgroups: " + group,
			"Subject: " + subj,
			"Message-ID: " + id,
			"Date: " + nowDate(),
		}, "Counter cap body.\r\n")
		s.AssertAccepted(t, id, art)
	}

	feedPeerGroup("peer1.example", "comp.misc", "peer1 first")
	feedPeerGroup("peer2.example", "alt.misc", "peer2 first")
	feedPeerGroup("peer1.example", "comp.misc", "peer1 second at cap")
	feedPeerGroup("peer3.example", "misc.general", "peer3 beyond cap")

	// Wait past stats_interval => 1 so AssertFilterHealthy's sentinel triggers writestats()
	// before rejecting and stopping innd, flushing the exact 4-article counters to disk.
	time.Sleep(2100 * time.Millisecond)
	s.AssertFilterHealthy(t)

	statusBytes, err := os.ReadFile(s.MetricsStatus)
	if err != nil {
		t.Fatalf("read metrics status %s: %v", s.MetricsStatus, err)
	}
	text := string(statusBytes)
	for _, want := range []string{
		"peer_peer1.example=2",
		"peer_peer2.example=1",
		"hierarchy_comp=2",
		"hierarchy_alt=1",
	} {
		if !hasMetricLine(text, want) {
			t.Errorf("metrics status lacks %q:\n%s", want, text)
		}
	}
	for _, forbid := range []string{"peer_peer3.example=", "hierarchy_misc="} {
		if strings.Contains(text, forbid) {
			t.Errorf("metrics status unexpectedly contains %q beyond cap:\n%s", forbid, text)
		}
	}
}

// TestReasonCodes verifies fix/cf-reason-codes (finding #11): Bad_Hosts emits CF-BAD-HOST and
// misplaced yEnc, uuencode, raw Base64, and MIME binaries emit their specific CF-BINARY-* codes.
func TestReasonCodes(t *testing.T) {
	requireFix(t, "fix/cf-reason-codes")

	// Explicit threshold for the raw Base64 cases: max_base64_lines => 10; the fixtures supply
	// 25 lines of 72-char [A-Za-z0-9+/] (squarely inside cleanfeed's 59..76 char range) with
	// no Content-Type or Content-Transfer-Encoding header.
	const maxB64Lines = 10
	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"block_binaries => 1",
			"detect_mime_binaries => 1",
			fmt.Sprintf("max_base64_lines => %d", maxB64Lines),
		),
		ExternalFiles: map[string]string{
			"bad_hosts": "bad-host.example\n",
		},
	})

	t.Run("bad_host", func(t *testing.T) {
		id := msgID(t)
		art := buildArticle(id, "comp.misc", "Bad host test",
			[]string{"NNTP-Posting-Host: bad-host.example"}, "Body.\r\n")
		s.AssertRejected(t, id, art, "CF-BAD-HOST")
	})

	t.Run("misplaced_yenc", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "binary_yenc.art", id), "CF-BINARY-YENC")
	})

	t.Run("misplaced_uuencode", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "binary_uuencode.art", id), "CF-BINARY-UUENCODE")
	})

	// LF-only raw Base64 control: 15 CRLF filler lines ensure innd's ARTparsebody sets
	// __LINES__ > max_base64_lines(10), followed by 25 bare-LF 72-char Base64 lines sent
	// verbatim (without CRLF rewriting) plus the closing "\r\n.\r\n". This exercises
	// fix/cf-reason-codes's CF-BINARY-BASE64 mapping independently of the CRLF heuristic
	// tested in TestRawBase64CRLF.
	t.Run("misplaced_raw_base64_lf_control", func(t *testing.T) {
		id := msgID(t)
		const b6472 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx"
		var b strings.Builder
		b.WriteString("Path: peer.example!not-for-mail\r\n")
		b.WriteString("From: Binary Poster <binposter@example.invalid>\r\n")
		b.WriteString("Newsgroups: comp.misc\r\n")
		b.WriteString("Subject: Raw base64 LF-only control (25 lines > max_base64_lines=10)\r\n")
		b.WriteString("Message-ID: " + id + "\r\n")
		b.WriteString("Date: " + nowDate() + "\r\n")
		b.WriteString("\r\n")
		b.WriteString(strings.Repeat("Plain filler line so __LINES__ exceeds max_base64_lines.\r\n", 15))
		b.WriteString(strings.Repeat(b6472+"\n", 25))
		b.WriteString("end\r\n.\r\n")
		s.AssertRejectedWireExact(t, id, b.String(), "CF-BINARY-BASE64")
	})

	t.Run("misplaced_mime", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejected(t, id, loadFixture(t, "binary_mime_zip.art", id), "CF-BINARY-MIME")
	})

	s.AssertFilterHealthy(t)
}

// TestRawBase64CRLF verifies fix/cf-raw-base64-crlf (X11): wire-format CRLF raw Base64
// bodies exceeding max_base64_lines are detected and rejected by is_binary().
func TestRawBase64CRLF(t *testing.T) {
	requireFix(t, "raw-base64-crlf")

	const maxB64Lines = 10
	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"block_binaries => 1",
			"detect_mime_binaries => 1",
			fmt.Sprintf("max_base64_lines => %d", maxB64Lines),
		),
	})

	// Standard NNTP CRLF raw Base64 (25 x 72-char lines > max_base64_lines=10).
	// On fix/cf-raw-base64-crlf alone (without fix/cf-reason-codes), reject("Binary: misplaced binary")
	// emits CF-BINARY-MIME; with fix/cf-reason-codes merged, it emits CF-BINARY-BASE64.
	t.Run("misplaced_raw_base64_crlf", func(t *testing.T) {
		id := msgID(t)
		s.AssertRejectedAny(t, id, loadFixture(t, "binary_raw_base64.art", id),
			"CF-BINARY-BASE64", "CF-BINARY-MIME")
	})

	s.AssertFilterHealthy(t)
}

// TestWordlists verifies fix/cf-wordlists: nizoral, sildenafil, torture, and suduce each score
// on their own after adding the missing '|' separators in $drugs and $one_point_words.
func TestWordlists(t *testing.T) {
	requireFix(t, "fix/cf-wordlists")

	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig(
			"do_scoring_filter => 1",
			"aggressive => 1",
		),
	})

	// Repeat each word enough times in Subject to exceed scoring threshold (> 7) on its own
	// (2-point words x4 = 8; 1-point words x8 = 8), keeping Subject short and lowercase.
	for _, tc := range []struct {
		name    string
		subject string
	}{
		{"nizoral", "nizoral nizoral nizoral nizoral"},
		{"sildenafil", "sildenafil sildenafil sildenafil sildenafil"},
		{"torture", "torture torture torture torture torture torture torture torture"},
		{"suduce", "suduce suduce suduce suduce suduce suduce suduce suduce"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := msgID(t)
			s.AssertRejected(t, id, buildArticle(id, "comp.misc", tc.subject, nil, "Body.\r\n"), "CF-SCORING")
		})
	}

	t.Run("benign_control", func(t *testing.T) {
		id := msgID(t)
		s.AssertAccepted(t, id, buildArticle(id, "comp.misc", "ordinary networking discussion", nil, "Body.\r\n"))
	})

	s.AssertFilterHealthy(t)
}

// TestHeaderZeroEmptyMissing verifies empty, missing, and "0" values for From, Subject, and
// Message-ID through real innd. Empty/missing headers and Message-ID: 0 run on every branch;
// literal "0" From/Subject acceptance is gated on fix/cf-subject-zero.
func TestHeaderZeroEmptyMissing(t *testing.T) {
	s := NewSite(t, SiteOptions{
		LocalConfig: withConfig("do_scoring_filter => 1"),
	})

	t.Run("subject_zero_accepted", func(t *testing.T) {
		requireFix(t, "fix/cf-subject-zero")
		id := msgID(t)
		s.AssertAccepted(t, id, buildArticle(id, "comp.misc", "0", nil, "Zero subject body.\r\n"))
	})

	t.Run("from_zero_accepted", func(t *testing.T) {
		requireFix(t, "fix/cf-subject-zero")
		id := msgID(t)
		art := buildCustomArticle([]string{
			"Path: peer.example!not-for-mail",
			"From: 0",
			"Newsgroups: comp.misc",
			"Subject: Normal subject",
			"Message-ID: " + id,
			"Date: " + nowDate(),
		}, "Zero from body.\r\n")
		s.AssertAccepted(t, id, art)
	})

	// Shared checks: missing or empty required headers and Message-ID: 0 must be rejected (437,
	// by innd ARTclean before filter_art or by cleanfeed) without crashing filter_art.
	for _, tc := range []struct {
		name    string
		headers func(id string) []string
	}{
		{
			name: "subject_empty",
			headers: func(id string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"From: E2E Tester <tester@example.invalid>",
					"Newsgroups: comp.misc",
					"Subject:",
					"Message-ID: " + id,
					"Date: " + nowDate(),
				}
			},
		},
		{
			name: "subject_missing",
			headers: func(id string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"From: E2E Tester <tester@example.invalid>",
					"Newsgroups: comp.misc",
					"Message-ID: " + id,
					"Date: " + nowDate(),
				}
			},
		},
		{
			name: "from_empty",
			headers: func(id string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"From:",
					"Newsgroups: comp.misc",
					"Subject: Empty from",
					"Message-ID: " + id,
					"Date: " + nowDate(),
				}
			},
		},
		{
			name: "from_missing",
			headers: func(id string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"Newsgroups: comp.misc",
					"Subject: Missing from",
					"Message-ID: " + id,
					"Date: " + nowDate(),
				}
			},
		},
		{
			name: "msgid_empty",
			headers: func(_ string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"From: E2E Tester <tester@example.invalid>",
					"Newsgroups: comp.misc",
					"Subject: Empty msgid",
					"Message-ID:",
					"Date: " + nowDate(),
				}
			},
		},
		{
			name: "msgid_missing",
			headers: func(_ string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"From: E2E Tester <tester@example.invalid>",
					"Newsgroups: comp.misc",
					"Subject: Missing msgid",
					"Date: " + nowDate(),
				}
			},
		},
		{
			name: "msgid_zero",
			headers: func(_ string) []string {
				return []string{
					"Path: peer.example!not-for-mail",
					"From: E2E Tester <tester@example.invalid>",
					"Newsgroups: comp.misc",
					"Subject: Zero msgid",
					"Message-ID: 0",
					"Date: " + nowDate(),
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offerID := msgID(t)
			art := buildCustomArticle(tc.headers(offerID), "Header validation body.\r\n")
			code, line := s.FeedRaw(t, offerID, art)
			if code != 437 {
				t.Errorf("%s: got %q (code %d), want 437 rejected", tc.name, line, code)
			}
		})
	}

	s.AssertFilterHealthy(t)
}

func hasMetricLine(text, want string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
