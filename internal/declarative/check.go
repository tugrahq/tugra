package declarative

import (
	"fmt"
	"slices"
)

// Report says what a file that passed the check contains and needs. It holds
// names and counts, never values.
type Report struct {
	Tenants, Permissions, Roles, Clients int
	// SystemClients counts the clients of the system realm, which are not in Clients.
	SystemClients int
	// Variables are the environment variables that the file refers to, and Files
	// the files it reads, both sorted.
	Variables, Files []string
	// IdentityProviders lists the providers that the file defines, such as "acme/google".
	IdentityProviders []string
	// Adopt lists the objects that claim an existing one, such as "role acme/admin".
	Adopt []string
	// Outside lists references to objects that the file does not define. They
	// have to exist when the file is applied, which only a database can say.
	Outside []string
}

// Check reads the file at path as the server does at startup, with Load, so
// that a file is wrong for both or for neither and the messages are the same.
// It reads no database and opens no connection. A reference that cannot be
// resolved is an error, as at startup, so the variables and the files that the
// file names must exist where Check runs.
func Check(path string) (Report, error) {
	variables, files := map[string]bool{}, map[string]bool{}
	env := Env{
		Lookup: func(name string) (string, bool) {
			variables[name] = true
			return Env{}.lookup(name)
		},
		ReadFile: func(path string) ([]byte, error) {
			files[path] = true
			return Env{}.read(path)
		},
	}
	file, err := Load(path, env)
	if err != nil {
		return Report{}, err
	}
	r := report(file)
	r.Variables, r.Files = sortedKeys(variables), sortedKeys(files)
	return r, nil
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func report(f File) Report {
	r := Report{Tenants: len(f.Tenants), SystemClients: len(f.System.Clients)}
	adopt := func(adopt bool, format string, args ...any) {
		if adopt {
			r.Adopt = append(r.Adopt, fmt.Sprintf(format, args...))
		}
	}
	outside := func(realm string, clients []Client, roles map[string]bool) {
		ids := map[string]bool{}
		for _, c := range clients {
			ids[c.ID] = true
		}
		for _, c := range clients {
			adopt(c.Adopt, "client %s/%s", realm, c.ID)
			for _, role := range c.Roles {
				if !roles[role] {
					r.Outside = append(r.Outside, fmt.Sprintf("client %s/%s has the role %s", realm, c.ID, role))
				}
			}
			if c.LoginClient != "" && !ids[c.LoginClient] {
				r.Outside = append(r.Outside, fmt.Sprintf("client %s/%s has the login client %s", realm, c.ID, c.LoginClient))
			}
		}
	}
	outside("system", f.System.Clients, nil)
	for _, t := range f.Tenants {
		r.Permissions += len(t.Permissions)
		r.Roles += len(t.Roles)
		r.Clients += len(t.Clients)
		adopt(t.Adopt, "tenant %s", t.ID)
		for _, p := range t.IdentityProviders {
			r.IdentityProviders = append(r.IdentityProviders, t.ID+"/"+p.Provider)
		}
		for _, p := range t.Permissions {
			adopt(p.Adopt, "permission %s/%s", t.ID, p.Name)
		}
		roles := map[string]bool{}
		for _, role := range t.Roles {
			roles[role.ID] = true
			adopt(role.Adopt, "role %s/%s", t.ID, role.ID)
		}
		outside(t.ID, t.Clients, roles)
	}
	return r
}
