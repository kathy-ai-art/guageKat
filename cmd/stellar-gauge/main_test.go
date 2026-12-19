package main

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/posture-sec/guage/internal/model"
	"github.com/posture-sec/guage/internal/run"
)

func testParseFailOnBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		value  string
		want   model.Severity
		wantOK bool
	}{
		{name: "unknown falls back to info and fails", value: "bogus", want: model.SevInfo, wantOK: false},
		{name: "empty is unknown", value: "", want: model.SevInfo, wantOK: false},
		{name: "case sensitive", value: "HIGH", want: model.SevInfo, wantOK: false},
		{name: "high", value: "high", want: model.SevHigh, wantOK: true},
		{name: "warn", value: "warn", want: model.SevWarn, wantOK: true},
		{name: "info", value: "info", want: model.SevInfo, wantOK: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseFailOn(tc.value)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("parseFailOn(%q) = (%q, %v), want (%q, %v)", tc.value, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func testParseConcurrencyBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		value  string
		want   int
		wantOK bool
	}{
		{name: "zero is out of range", value: "0", want: 0, wantOK: false},
		{name: "negative is out of range", value: "-1", want: 0, wantOK: false},
		{name: "above cap", value: "33", want: 0, wantOK: false},
		{name: "not a number", value: "abc", want: 0, wantOK: false},
		{name: "empty", value: "", want: 0, wantOK: false},
		{name: "minimum", value: "1", want: 1, wantOK: true},
		{name: "representative", value: "8", want: 8, wantOK: true},
		{name: "maximum", value: "32", want: 32, wantOK: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseConcurrency(tc.value)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("parseConcurrency(%q) = (%d, %v), want (%d, %v)", tc.value, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func testValidFormatBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "empty", value: "", want: false},
		{name: "wrong case", value: "JSON", want: false},
		{name: "unknown", value: "yaml", want: false},
		{name: "padded", value: " text", want: false},
		{name: "text", value: "text", want: true},
		{name: "json", value: "json", want: true},
		{name: "markdown", value: "markdown", want: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := validFormat(tc.value); got != tc.want {
				t.Fatalf("validFormat(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func testReportErrorBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantCode   int
		wantOutput string
	}{
		{name: "nil error is a source failure", err: nil, wantCode: int(model.ExitSource), wantOutput: "stellar-gauge: <nil>\n"},
		{name: "usage error", err: fmt.Errorf("%w: no policy", run.ErrUsage), wantCode: int(model.ExitUsage), wantOutput: "stellar-gauge: " + run.ErrUsage.Error() + ": no policy\n"},
		{name: "wrapped usage error", err: fmt.Errorf("outer: %w: bad flag", run.ErrUsage), wantCode: int(model.ExitUsage), wantOutput: "stellar-gauge: outer: " + run.ErrUsage.Error() + ": bad flag\n"},
		{name: "other error is a source failure", err: errors.New("horizon unreachable"), wantCode: int(model.ExitSource), wantOutput: "stellar-gauge: horizon unreachable\n"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stderr bytes.Buffer
			got := reportError(&stderr, tc.err)
			if got != tc.wantCode {
				t.Fatalf("reportError(%v) = %d, want %d", tc.err, got, tc.wantCode)
			}
			if stderr.String() != tc.wantOutput {
				t.Fatalf("reportError(%v) wrote %q, want %q", tc.err, stderr.String(), tc.wantOutput)
			}
		})
	}
}
