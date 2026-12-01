package scoring

import "claude-environment-check/internal/model"

// Apply учитывает вес только тех проверок, для которых получен результат. Успешность каждой проверки отдельно определяется её статусом.
func Apply(r *model.Report) {
	total, known := 0, 0
	for _, check := range r.Checks {
		if check.Weight <= 0 {
			continue
		}
		total += check.Weight
		if check.Status == model.Pass || check.Status == model.Warn || check.Status == model.Fail {
			known += check.Weight
		}
	}
	r.Coverage = 0
	if total > 0 {
		r.Coverage = known * 100 / total
	}
}
