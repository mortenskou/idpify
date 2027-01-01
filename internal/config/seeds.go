package config

// CheckUserSeeds checks users as the configuration file's seeds would be
// checked, against base's settings (its admin and clients; its own users
// are left out), without reading the environment, and returns them as
// loading leaves them (defaults applied). Errors name the user. An import
// uses it.
func CheckUserSeeds(base *Config, users []UserSeed) ([]UserSeed, error) {
	c := *base
	c.Users, c.Snapshot = users, nil
	doc, err := Marshal(&c, nil)
	if err != nil {
		return nil, err
	}
	checked, err := parse("users", doc, noEnv)
	if err != nil {
		return nil, err
	}
	return checked.Users, nil
}
