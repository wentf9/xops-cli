package lineedit

import "testing"

func TestComputeViewport_RetainsClusterUnderCursor(t *testing.T) {
	cases := []struct {
		name       string
		buf        string
		cursor     int
		viewOffset int
		promptW    int
		cols       int
		wantVis    string
		wantOff    int
		wantCol    int
	}{
		{
			name:       "wide_cjk_ab中_cursor2_cols10",
			buf:        "ab中",
			cursor:     2,
			viewOffset: 0,
			promptW:    6,
			cols:       10,
			wantVis:    "b中",
			wantOff:    1,
			wantCol:    7,
		},
		{
			name:       "ascii_abcd_cursor3_cols10",
			buf:        "abcd",
			cursor:     3,
			viewOffset: 0,
			promptW:    6,
			cols:       10,
			wantVis:    "bcd",
			wantOff:    1,
			wantCol:    8,
		},
		{
			name:       "cursor_at_end_keeps_curW_zero",
			buf:        "abc",
			cursor:     3,
			viewOffset: 0,
			promptW:    6,
			cols:       10,
			wantVis:    "abc",
			wantOff:    0,
			wantCol:    9,
		},
		{
			name:       "curW_exceeds_maxTextCols_scrolls_to_cursor",
			buf:        "a中",
			cursor:     1,
			viewOffset: 0,
			promptW:    8,
			cols:       10,
			wantVis:    "",
			wantOff:    1,
			wantCol:    8,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vis, off, col := computeViewport([]rune(tc.buf), tc.cursor, tc.viewOffset, tc.promptW, tc.cols)
			if string(vis) != tc.wantVis || off != tc.wantOff || col != tc.wantCol {
				t.Fatalf("computeViewport(%q, cur=%d, off=%d, promptW=%d, cols=%d) = (%q, off=%d, col=%d), want (%q, off=%d, col=%d)",
					tc.buf, tc.cursor, tc.viewOffset, tc.promptW, tc.cols,
					string(vis), off, col, tc.wantVis, tc.wantOff, tc.wantCol)
			}
		})
	}
}

func TestEditState_InsertRuneClusterAlignment(t *testing.T) {
	st1 := &editState{maxLineBytes: 1024}
	st1.setBuf([]rune("\u0301"), 0)
	st1.insertRune('e')
	if string(st1.buf) != "e\u0301" || st1.cursor != 2 {
		t.Fatalf("在 \\u0301 前插入 'e' = (%q, cur=%d), want (%q, 2)", string(st1.buf), st1.cursor, "e\u0301")
	}
	st1.insertRune('z')
	if string(st1.buf) != "e\u0301z" || st1.cursor != 3 {
		t.Fatalf("后续插入 'z' 撕裂了合并字素簇: (%q, cur=%d)", string(st1.buf), st1.cursor)
	}

	st2 := &editState{maxLineBytes: 1024}
	st2.setBuf([]rune("🇺🇸"), 0)
	st2.insertRune('\U0001F1E8')
	if string(st2.buf) != "🇨🇺🇸" || st2.cursor != 2 {
		t.Fatalf("在 🇺🇸 前插入 🇨 = (%q, cur=%d), want (%q, 2)", string(st2.buf), st2.cursor, "🇨🇺🇸")
	}
	st2.insertRune('x')
	if string(st2.buf) != "🇨🇺x🇸" || st2.cursor != 3 {
		t.Fatalf("后续插入 'x' 撕裂了 🇨🇺 字素簇: (%q, cur=%d)", string(st2.buf), st2.cursor)
	}

	st3 := &editState{maxLineBytes: 1024}
	st3.setBuf([]rune("e\u0301"), 1)
	st3.insertRune('a')
	if string(st3.buf) != "ae\u0301" || st3.cursor != 1 {
		t.Fatalf("中段 cursor 插入前对齐失败: (%q, cur=%d), want (%q, 1)", string(st3.buf), st3.cursor, "ae\u0301")
	}
}

func TestDecodeKittyCSIu_StrictGrammarValidation(t *testing.T) {
	reject := []string{
		"13;1:",
		"13;:",
		"13:???;1",
		"13:;1",
		"13:13:;1",
		"13;1;extra;more",
		"13;1;13;14",
		"13;1;???",
		"13;1;extra",
		"13;1;",
		"13;",
		"13;1;:13",
		"13;1;13::10",
		"13;1;13:",
	}
	for _, p := range reject {
		if kind, ok := decodeKittyCSIu(p); ok || kind != EventInvalid {
			t.Errorf("decodeKittyCSIu(%q) = (%v, %v), want rejected (EventInvalid, false)", p, kind, ok)
		}
	}

	accept := []struct {
		params string
		want   EventKind
	}{
		{params: "13:13;1", want: EventEnter},
		{params: "13::13;1", want: EventEnter},
		{params: "13:13:13;1:1;13", want: EventEnter},
		{params: "13;1;13:10", want: EventEnter},
		{params: "13;;13", want: EventEnter},
	}
	for _, tc := range accept {
		if kind, ok := decodeKittyCSIu(tc.params); !ok || kind != tc.want {
			t.Errorf("decodeKittyCSIu(%q) = (%v, %v), want (%v, true)", tc.params, kind, ok, tc.want)
		}
	}
}
