package scan

import (
	"encoding/json"
	"fmt"
	"regexp"

	"sekscan/internal/model"
)

var qualityGrade = regexp.MustCompile(`^[A-F][+-]?$`)

func ParseSBOMQS(data []byte) (*model.SBOMQuality, error) {
	type category struct {
		Category string
		Score    *float64
	}
	var doc struct {
		Files []struct {
			Score      *float64 `json:"sbom_quality_score"`
			Grade      string
			Spec       string
			Components *int `json:"num_components"`
			// The upstream v2 JSON field has an extra s.
			Categories    []category `json:"comprehenssive"`
			Comprehensive []category `json:"comprehensive"`
		}
	}
	if json.Unmarshal(data, &doc) != nil || len(doc.Files) != 1 {
		return nil, fmt.Errorf("expected a single sbomqs report")
	}
	f := doc.Files[0]
	if f.Spec != "cyclonedx" || f.Score == nil || *f.Score < 0 || *f.Score > 10 || f.Components == nil || *f.Components < 0 || !qualityGrade.MatchString(f.Grade) {
		return nil, fmt.Errorf("invalid sbomqs score, grade or inventory")
	}
	q := &model.SBOMQuality{Score: *f.Score, Grade: f.Grade, Components: *f.Components, Categories: map[string]float64{}}
	for _, c := range append(f.Categories, f.Comprehensive...) {
		if c.Category == "" || len(c.Category) > 80 || c.Score == nil || *c.Score < 0 || *c.Score > 10 {
			return nil, fmt.Errorf("invalid sbomqs category")
		}
		q.Categories[c.Category] = *c.Score
	}
	return q, nil
}
