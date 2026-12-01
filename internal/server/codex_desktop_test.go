package server

import "testing"

func TestListCodexDesktopThreadsLive(t *testing.T) {
	threads := listCodexDesktopThreads(10)
	t.Logf("discovered %d Codex Desktop threads (codex bin=%q)", len(threads), resolveCodexBinary())
	for i, th := range threads {
		if i < 5 {
			t.Logf("  [%d] id=%s name=%q repo=%q model=%q", i+1, th.ThreadID, th.ThreadName, th.RepoName, th.Model)
		}
	}
	if len(threads) >= 2 {
		msgs, err := readCodexDesktopThreadMessages(threads[1].ThreadID, 20)
		if err != nil {
			t.Fatalf("readCodexDesktopThreadMessages failed: %v", err)
		}
		t.Logf("read %d historical messages from thread %q", len(msgs), threads[1].ThreadName)
		for i, m := range msgs {
			if i < 4 {
				t.Logf("    [%s] %s", m.Role, m.Text[:min(80, len(m.Text))])
			}
		}
	}
	dshThreads := listLocalThreadsBySource("deepseek_harness", 20)
	t.Logf("discovered %d DeepSeek Harness (~/.dsh) threads", len(dshThreads))
	if len(dshThreads) > 0 {
		p1, err := readCodexDesktopThreadMessagesPage(dshThreads[0].ThreadID, 20, 0, false)
		if err != nil {
			t.Fatalf("read DSH zstd thread failed: %v", err)
		}
		t.Logf("DSH thread %q: total=%d start=%d hasMore=%v page=%d changedFiles=%d", dshThreads[0].ThreadName, p1.TotalCount, p1.StartIndex, p1.HasMore, len(p1.Messages), len(p1.ChangedFiles))
		if p1.HasMore {
			p2, err := readCodexDesktopThreadMessagesPage(dshThreads[0].ThreadID, 20, p1.StartIndex, false)
			if err != nil {
				t.Fatalf("read DSH older page failed: %v", err)
			}
			t.Logf("DSH older page: start=%d count=%d hasMore=%v", p2.StartIndex, len(p2.Messages), p2.HasMore)
		}
	}
	codexAll := listLocalThreadsBySource("codex_cli", 260)
	dirSet := map[string]bool{}
	for _, th := range codexAll {
		dirSet[th.WorkingDir] = true
	}
	t.Logf("Codex SQLite discovered %d threads across %d unique directories", len(codexAll), len(dirSet))
	if len(codexAll) >= 2 {
		p1, err := readCodexDesktopThreadMessagesPage(codexAll[1].ThreadID, 40, 0, false)
		if err != nil {
			t.Fatalf("Codex SQLite page failed: %v", err)
		}
		t.Logf("Codex thread %q: total=%d start=%d hasMore=%v page=%d changedFiles=%d", codexAll[1].ThreadName, p1.TotalCount, p1.StartIndex, p1.HasMore, len(p1.Messages), len(p1.ChangedFiles))
		if p1.HasMore {
			p2, err := readCodexDesktopThreadMessagesPage(codexAll[1].ThreadID, 40, p1.StartIndex, false)
			if err != nil {
				t.Fatalf("Codex SQLite older page failed: %v", err)
			}
			t.Logf("Codex older page: start=%d count=%d hasMore=%v", p2.StartIndex, len(p2.Messages), p2.HasMore)
		}
	}
}
