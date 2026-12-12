package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

// messageKey signs the messages the panel puts in redirect links. It lives only as long as the
// process, so a message in flight across a restart is dropped.
var messageKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("web: no randomness for the message key: " + err.Error())
	}
	return k
}()

func messageSig(kind, msg string) string {
	m := hmac.New(sha256.New, messageKey)
	m.Write([]byte(kind + "\x00" + msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// withMessage returns target with msg added to its query as kind ("flash" or "error"), signed
// so that queryMessage shows it.
func withMessage(target, kind, msg string) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + kind + "=" + url.QueryEscape(msg) + "&" + kind + "_sig=" + messageSig(kind, msg)
}

// queryMessage returns the request's message of kind when the panel signed it, else nothing.
func queryMessage(r *http.Request, kind string) string {
	q := r.URL.Query()
	msg := q.Get(kind)
	if msg == "" || !hmac.Equal([]byte(q.Get(kind+"_sig")), []byte(messageSig(kind, msg))) {
		return ""
	}
	return msg
}
