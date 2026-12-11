package shop

import "fmt"

// Repo stores items.
type Repo struct{ items []int }

func (r *Repo) Add(item int, label string) error {
	if item < 0 {
		return fmt.Errorf("negative: %s", label)
	}
	r.items = append(r.items, item)
	return nil
}

func Sum(values []int) int {
	total := 0
	for _, value := range values {
		total += value
	}
	return total
}
