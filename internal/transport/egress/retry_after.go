package egress

import (
	"net/textproto"
	"strconv"
	"time"
)

// RetryAfter returns the provider's delay, or zero if the header is unusable.
func RetryAfter(response BoundedResponse) time.Duration {
	value := textproto.MIMEHeader(response.Header).Get("Retry-After")
	if seconds, err := strconv.ParseUint(value, 10, 33); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := time.Parse(time.RFC1123, value); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}
