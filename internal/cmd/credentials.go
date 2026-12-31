package cmd

import "errors"

// validateCredentials checks the TURN credentials. They are optional as a server
// might not require authentication, but they are only useful together.
func validateCredentials(username, password string) error {
	if username == "" && password != "" {
		return errors.New("please supply a username")
	}
	if username != "" && password == "" {
		return errors.New("please supply a password")
	}
	return nil
}
