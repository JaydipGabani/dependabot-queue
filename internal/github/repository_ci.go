package github

import (
	"encoding/json"
	"errors"
)

type contextSource struct {
	name string
	app  int64 // Zero represents a repository rule that accepts any source.
}

type nativeRequirements map[contextSource]bool

func (req nativeRequirements) add(name string, source json.RawMessage) error {
	if !validName(name) {
		return errInvalid
	}
	var app int64
	if source != nil && string(source) != "null" {
		if err := json.Unmarshal(source, &app); err != nil || (app <= 0 && app != -1) {
			return errInvalid
		}
		if app == -1 {
			app = 0
		}
	}
	req[contextSource{name, app}] = false
	if len(req) > 256 {
		return errors.New("too many repository-required checks; refusing partial CI policy")
	}
	return nil
}

// Use the read-only branch summary and active rules (including inherited rules),
// not the Administration-protected branch-management endpoint or PR workflow YAML.
func (r reader) requiredOnMaster(base string) (nativeRequirements, error) {
	var branch struct {
		Name       string
		Commit     struct{ SHA string }
		Protected  *bool
		Protection *struct {
			Enabled *bool
			Status  *struct {
				Level    string `json:"enforcement_level"`
				Contexts []string
				Checks   []struct {
					Context string
					AppID   json.RawMessage `json:"app_id"`
				}
			} `json:"required_status_checks"`
		}
	}
	if _, err := r.get("/branches/master", &branch); err != nil {
		return nil, err
	}
	if branch.Name != "master" || branch.Protected == nil || !shaPattern.MatchString(branch.Commit.SHA) {
		return nil, errInvalid
	}
	if branch.Commit.SHA != base {
		return nil, errChanged
	}
	req := nativeRequirements{}
	if !*branch.Protected && branch.Protection != nil && branch.Protection.Enabled != nil && *branch.Protection.Enabled {
		return nil, errInvalid
	}
	if *branch.Protected {
		if branch.Protection == nil || branch.Protection.Enabled == nil {
			return nil, errors.New("incomplete branch protection summary")
		}
		if *branch.Protection.Enabled {
			s := branch.Protection.Status
			if s == nil || (s.Level != "everyone" && s.Level != "non_admins" && s.Level != "off") {
				return nil, errors.New("unknown required status check policy")
			}
			if s.Level != "off" {
				if s.Checks == nil || s.Contexts == nil {
					return nil, errInvalid
				}
				names := map[string]bool{}
				for _, c := range s.Checks {
					if c.AppID == nil { // Missing source metadata is not an explicit null (any app).
						return nil, errInvalid
					}
					if err := req.add(c.Context, c.AppID); err != nil {
						return nil, err
					}
					names[c.Context] = true
				}
				for _, name := range s.Contexts {
					if !names[name] {
						return nil, errInvalid
					}
				}
			}
		}
	}
	type rule struct {
		Type       string
		Parameters struct {
			Checks []struct {
				Context string
				AppID   json.RawMessage `json:"integration_id"`
			} `json:"required_status_checks"`
		}
	}
	rules, err := list[rule](r, "/rules/branches/master", nil)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		switch rule.Type {
		case "":
			return nil, errInvalid
		case "workflows":
			return nil, errors.New("required-workflow rules cannot be verified from named status checks")
		case "required_status_checks":
			if rule.Parameters.Checks == nil {
				return nil, errInvalid
			}
			for _, c := range rule.Parameters.Checks {
				if err := req.add(c.Context, c.AppID); err != nil {
					return nil, err
				}
			}
		}
	}
	return req, nil
}

// Match only observed sources. A legacy status cannot attest an app-pinned rule.
// Conclusions, pending work and the authenticated GitHub rollup are evaluated separately.
func (req nativeRequirements) evidence(repo string, statuses []status, checks []check) (missing, positive bool) {
	for _, s := range statuses {
		key := contextSource{name: s.Context}
		if _, ok := req[key]; ok {
			req[key] = true
		}
	}
	for _, c := range checks {
		actions := c.run(repo).id > 0
		if c.App.ID == actionsApp && !actions {
			continue
		}
		anySource, exact := contextSource{name: c.Name}, contextSource{c.Name, c.App.ID}
		if _, ok := req[anySource]; ok {
			req[anySource] = true
		}
		_, pinned := req[exact]
		if pinned {
			req[exact] = true
		}
		if c.Status == "completed" && c.Conclusion == "success" && (actions || pinned) {
			positive = true
		}
	}
	for _, seen := range req {
		if !seen {
			return true, positive
		}
	}
	return false, positive
}
