package compose

import (
	"strings"
	"testing"
)

// The defaults are pins, never a moving tag: docker re-reads a tag only when
// something pulls it, so a fleet on :latest sits on whatever it first pulled
// while upstream moves on, and nothing on the node says so. The test names the
// property, not the versions — a bump is a deliberate edit next to the comment
// that says what the new version gives us.
func TestDefaultImagesArePinnedToATag(t *testing.T) {
	for _, image := range []string{DefaultCaddyImage, DefaultBlockyImage, DefaultMihomoImage, DefaultXrayImage} {
		// A colon is a tag separator only after the last slash: the port of a
		// registry (`registry:5000/caddy`) is not a tag.
		colon, slash := strings.LastIndex(image, ":"), strings.LastIndex(image, "/")
		if colon <= slash || colon == len(image)-1 {
			t.Errorf("default image %q carries no tag", image)
			continue
		}
		if tag := image[colon+1:]; tag == "latest" {
			t.Errorf("default image %q follows :latest", image)
		}
	}
}
