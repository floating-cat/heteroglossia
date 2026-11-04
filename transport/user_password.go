package transport

import "crypto/subtle"

type UserPassword struct {
	Username string
	Password string
}

func (u *UserPassword) IsEmpty() bool {
	return u == nil || (u.Username == "" && u.Password == "")
}

func (u *UserPassword) Equal(other *UserPassword) bool {
	return u.EqualCredentials(other.Username, other.Password)
}

func (u *UserPassword) EqualCredentials(username, password string) bool {
	usernameEq := subtle.ConstantTimeCompare([]byte(u.Username), []byte(username))
	passwordEq := subtle.ConstantTimeCompare([]byte(u.Password), []byte(password))
	return usernameEq == 1 && passwordEq == 1
}
