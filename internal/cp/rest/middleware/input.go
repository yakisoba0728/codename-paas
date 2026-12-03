package middleware

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

const maxJSONBody = 1 << 20

func CheckAccept(r *http.Request) error {
	values := r.Header.Values("Accept")
	if len(values) == 0 {
		return nil
	}
	specificity, quality := -1, 0.0
	for field := range strings.SplitSeq(strings.Join(values, ","), ",") {
		rank, q := jsonPreference(field)
		if rank > specificity || (rank == specificity && q > quality) {
			specificity, quality = rank, q
		}
	}
	if quality == 0 {
		return errcode.REQ005
	}
	return nil
}

func jsonPreference(field string) (int, float64) {
	media, params, err := mime.ParseMediaType(field)
	if err != nil {
		return -1, 0
	}
	quality := 1.0
	if q, ok := params["q"]; ok {
		quality, err = strconv.ParseFloat(q, 64)
		delete(params, "q")
	}
	if media == "application/json" && strings.EqualFold(params["charset"], "utf-8") {
		delete(params, "charset")
	}
	if err != nil || !(quality >= 0 && quality <= 1) || len(params) != 0 {
		return -1, 0
	}
	switch media {
	case "application/json":
		return 2, quality
	case "application/*":
		return 1, quality
	case "*/*":
		return 0, quality
	default:
		return -1, 0
	}
}

func ReadJSON(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.ContentLength > maxJSONBody {
		return nil, errcode.REQ003
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, errcode.REQ001
	}
	if !jsonContentType(r.Header) {
		return nil, errcode.REQ004
	}
	body := http.MaxBytesReader(w, r.Body, maxJSONBody)
	data, err := io.ReadAll(body)
	_ = body.Close()
	if errors.As(err, new(*http.MaxBytesError)) {
		return nil, errcode.REQ003
	}
	if err != nil || !jsontext.Value(data).IsValid() {
		return nil, errcode.REQ001
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

func jsonContentType(header http.Header) bool {
	values := header.Values("Content-Type")
	if len(values) != 1 || len(header.Values("Content-Encoding")) != 0 {
		return false
	}
	media, params, err := mime.ParseMediaType(values[0])
	return err == nil && media == "application/json" &&
		(len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))
}
