package skills

import _ "embed"

// CrolendarSkillMD embeds skills/crolendar/SKILL.md from its canonical repository
// path so `crolendar skill install` has a single source of truth without duplication.
//
//go:embed crolendar/SKILL.md
var CrolendarSkillMD []byte
