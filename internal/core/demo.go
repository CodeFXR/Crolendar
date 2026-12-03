package core

// DemoJobs returns generic in-memory sample jobs for preview (--demo),
// using declarative Schedule values with zero function closures and no panics.
func DemoJobs() []JobSpec {
	cronOrNone := func(expr string) Schedule {
		s, err := NewCronSchedule(expr, "")
		if err != nil {
			return NewNoneSchedule()
		}
		return s
	}
	return []JobSpec{
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "demo-backup",
			Title:         "Database Snapshot",
			Alias:         "DB Backup",
			Source:        "task",
			RawSchedule:   "0 2 * * *",
			ScheduleLabel: "Daily 02:00",
			Color:         "#0052D4",
			Schedule:      cronOrNone("0 2 * * *"),
		},
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "demo-cert-check",
			Title:         "TLS Certificate Renewal Check",
			Source:        "service",
			RawSchedule:   "0 9 * * 1,4",
			ScheduleLabel: "Mon, Thu 09:00",
			Color:         "#10B981",
			Schedule:      cronOrNone("0 9 * * 1,4"),
		},
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "demo-maint",
			Title:         "System Maintenance & Prune",
			Alias:         "System Maint",
			Source:        "system",
			RawSchedule:   "0 10 * * 5",
			ScheduleLabel: "Fri 10:00",
			Color:         "#F59E0B",
			Schedule:      cronOrNone("0 10 * * 5"),
		},
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "demo-sync",
			Title:         "Artifact Mirror Sync",
			Source:        "worker",
			RawSchedule:   "0 14 * * 1-5",
			ScheduleLabel: "Weekdays 14:00",
			Color:         "#EC4899",
			Schedule:      cronOrNone("0 14 * * 1-5"),
		},
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "demo-report",
			Title:         "Weekly Digest",
			Source:        "pipeline",
			RawSchedule:   "0 10 * * 5",
			ScheduleLabel: "Fri 10:00",
			Color:         "#7D56F4",
			Schedule:      cronOrNone("0 10 * * 5"),
		},
	}
}
