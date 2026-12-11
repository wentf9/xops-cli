package lineedit

import "github.com/wentf9/xops-cli/internal/entry/internal/termkit"

func RuneWidth(r rune) int {
	return termkit.RuneWidth(r)
}

func NextCluster(runes []rune, pos int) int {
	return termkit.NextCluster(runes, pos)
}

func PrevCluster(runes []rune, pos int) int {
	return termkit.PrevCluster(runes, pos)
}

func DisplayWidth(runes []rune) int {
	return termkit.DisplayWidth(runes)
}

func clusterWidth(cluster []rune) int {
	return termkit.ClusterWidth(cluster)
}

func StringWidth(s string) int {
	return termkit.StringWidth(s)
}
