package extract

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const sampleListing = `
7-Zip 25.01 : Copyright (c) 1999-2025 Igor Pavlov

--
Path = delivery.7z
Type = 7z
Physical Size = 220
Headers Size = 130
Solid = -
Blocks = 1

----------
Path = a.txt
Encrypted = +
Method = LZMA2:12 7zAES:19

Path = b.txt
Encrypted = -
Method = Copy
`

// TestArchiveListingRunsThroughSandbox validates that the archive details shown
// in the report are gathered without 7-Zip opening the delivery unsandboxed.
//
// Part of the system: boundary between the extract and sandbox modules.
// Expected outcome: the listing is requested from the sandbox for the input
// file, its metadata is complete, and partial output of a failing tool is kept.
func TestArchiveListingRunsThroughSandbox(t *testing.T) {
	t.Parallel()

	want := &ArchiveMetadata{
		Type:             "7z",
		PhysicalSize:     "220",
		HeadersSize:      "130",
		Solid:            "-",
		Blocks:           "1",
		Methods:          []string{"Copy", "LZMA2:12 7zAES:19"},
		HasEncryptedItem: true,
	}

	for name, toolErr := range map[string]error{
		"successful listing yields metadata":           nil,
		"listing of a damaged archive yields metadata": errors.New("exit status 2"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sb := &recordingSandbox{listing: sampleListing, inspectErr: toolErr}

			got := collect7zListMetadata(context.Background(), sb, "7z", "/in/delivery.7z")

			if !reflect.DeepEqual(got, want) {
				t.Errorf("metadata = %+v, want %+v", got, want)
			}
			wantCalls := []sandboxCall{{cmd: "7z", args: []string{"l", "-slt", "/in/delivery.7z"}, inputPath: "/in/delivery.7z"}}
			if !reflect.DeepEqual(sb.inspections, wantCalls) {
				t.Errorf("sandbox inspections = %+v, want %+v", sb.inspections, wantCalls)
			}
		})
	}
}

// TestUnusableArchiveListingIsIgnored validates that a hostile or failing
// listing neither blocks the run nor ends up in the report.
//
// Part of the system: 7-Zip listing parser in the extract module.
// Expected outcome: no metadata, and the call returns although the parser stops
// reading before the tool has written all of its output.
func TestUnusableArchiveListingIsIgnored(t *testing.T) {
	t.Parallel()

	for name, listing := range map[string]string{
		"empty listing yields no metadata":               "",
		"line above the length limit yields no metadata": "Type = 7z\n" + strings.Repeat("x", 4*1024*1024),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sb := &recordingSandbox{listing: listing}
			if got := collect7zListMetadata(context.Background(), sb, "7z", "/in/delivery.7z"); got != nil {
				t.Errorf("metadata = %+v, want nil", got)
			}
		})
	}
}
