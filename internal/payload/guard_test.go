package payload

import "testing"

// GuardVectors are copied into the WordPress plugin's tests: PHP and Go must
// produce the same hashes.
var guardVectors = []struct {
	files map[string]string
	want  string
}{
	{map[string]string{}, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	{map[string]string{
		"index.php":                GuardFileValue("aa", 405, 1700000000),
		"wp-content/uploads/a.jpg": GuardFileValue("", 2048, 1700000100),
		"wp-admin/ñ file.php":      GuardFileValue("bb", 0, 1),
		"Wp-config.php":            GuardFileValue("cc", 3, -5),
	}, "24fc40e295ff0318e7ce860ec29b418d6c0f6ae96bfabbc221b2abec19f4a662"},
}

func TestGuardHashVectors(t *testing.T) {
	for i, c := range guardVectors {
		if got := GuardHash(c.files); got != c.want {
			t.Errorf("vector %d: got %s want %s", i, got, c.want)
		}
	}
	if GuardEmailHash("  Admin@Example.COM ") != GuardEmailHash("admin@example.com") {
		t.Fatal("email hash must ignore case and spaces")
	}
	if GuardFileValue("ab", 0, -12) != "ab|0|-12" {
		t.Fatal(GuardFileValue("ab", 0, -12))
	}
}
