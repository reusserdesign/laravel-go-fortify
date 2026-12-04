package fortify

import (
	"fmt"
	"strings"

	"rsc.io/qr"
)

// QRCodeSVG returns an SVG of text as a QR code, 192 pixels square, dark
// gray on white, as Fortify draws two-factor QR codes. Put it in a page
// as-is; it has no XML declaration.
func QRCodeSVG(text string) (string, error) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}

	// One path of the dark modules, each run of them in a row as one
	// rectangle, in a view box one unit per module.
	var path strings.Builder
	for y := range code.Size {
		for x := 0; x < code.Size; x++ {
			if !code.Black(x, y) {
				continue
			}
			start := x
			for x+1 < code.Size && code.Black(x+1, y) {
				x++
			}
			fmt.Fprintf(&path, "M%d %dh%dv1h-%dz", start, y, x-start+1, x-start+1)
		}
	}

	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="192" height="192" viewBox="0 0 %[1]d %[1]d" shape-rendering="crispEdges">`+
			`<rect x="0" y="0" width="%[1]d" height="%[1]d" fill="#ffffff"/>`+
			`<path fill="#2d3748" d="%[2]s"/>`+
			`</svg>`,
		code.Size, path.String(),
	), nil
}
