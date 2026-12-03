package rest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const webhookPath = "/api/v1/hooks/github/{hookId}"

type ReceiveWebhook func(context.Context, ports.GitHubDelivery) (bool, error)

func webhookRouter(receive ReceiveWebhook) http.Handler {
	router := chi.NewRouter()
	router.Use(requestMetadata)
	router.NotFound(notFound)
	router.MethodNotAllowed(notFound)
	if receive != nil {
		router.Post(webhookPath, newWebhookLimiter().serve(rawWebhook(receive)))
	}
	return router
}

func rawWebhook(receive ReceiveWebhook) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		delivery, err := readGitHubDelivery(w, r)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		defer clear(delivery.Body)
		added, err := receive(r.Context(), delivery)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(server.WebhookAccepted{
			DeliveryId: server.UID(delivery.DeliveryID), Deduplicated: !added,
		})
	}
}

func readGitHubDelivery(w http.ResponseWriter, r *http.Request) (ports.GitHubDelivery, error) {
	var delivery ports.GitHubDelivery
	headers := r.Header
	if len(headers.Values("Content-Type")) != 1 || len(headers.Values("Content-Encoding")) != 0 {
		return delivery, errcode.REQ004
	}
	media, params, err := mime.ParseMediaType(headers.Get("Content-Type"))
	if err != nil || media != "application/json" ||
		(len(params) > 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return delivery, errcode.REQ004
	}
	for _, name := range []string{"X-GitHub-Event", "X-GitHub-Delivery", "X-Hub-Signature-256"} {
		if len(headers.Values(name)) != 1 {
			return delivery, errcode.REQ001
		}
	}
	delivery.HookID, err = work.ParseID(chi.URLParam(r, "hookId"))
	if err != nil {
		return delivery, errcode.RES001
	}
	delivery.DeliveryID, err = work.ParseID(strings.ToLower(headers.Get("X-GitHub-Delivery")))
	delivery.Event = headers.Get("X-GitHub-Event")
	if err != nil || (delivery.Event != "ping" && delivery.Event != "push") {
		return delivery, errcode.REQ001
	}
	delivery.Signature = headers.Get("X-Hub-Signature-256")
	text, prefix := strings.CutPrefix(delivery.Signature, "sha256=")
	if !prefix || len(text) != 64 || strings.ToLower(text) != text {
		return delivery, errcode.REQ001
	}
	if _, err := hex.DecodeString(text); err != nil {
		return delivery, errcode.REQ001
	}
	return readGitHubBody(w, r, delivery)
}

func readGitHubBody(w http.ResponseWriter, r *http.Request, delivery ports.GitHubDelivery) (ports.GitHubDelivery, error) {
	if r.ContentLength > supply.MaxWebhookBytes {
		return delivery, errcode.REQ003
	}
	limited := http.MaxBytesReader(w, r.Body, supply.MaxWebhookBytes)
	defer func() { _ = limited.Close() }()
	body, err := io.ReadAll(limited)
	if errors.As(err, new(*http.MaxBytesError)) {
		clear(body)
		return delivery, errcode.REQ003
	}
	if err != nil || len(body) == 0 {
		clear(body)
		return delivery, errcode.REQ001
	}
	delivery.Body = body
	return delivery, nil
}
