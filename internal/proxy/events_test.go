package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"code.sarnas.ru/api-gateway/internal/config"
)

func newEventPublisher(t *testing.T, url string, events []string) *Publisher {
	t.Helper()
	cfg := &config.Config{Webhooks: []config.WebhookConfig{{
		Name:       "hook",
		Transport:  config.TransportWebhook,
		WebhookURL: url,
		Events:     events,
	}}}
	p, err := NewPublisher(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestPublisherModuleEvent(t *testing.T) {
	body := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body <- data
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := newEventPublisher(t, srv.URL, []string{"fingerprint.ban"})
	p.PublishModuleEvent(ModuleEvent{
		Event:     "fingerprint.ban",
		Timestamp: time.Now().UTC(),
		Fields:    map[string]any{"kind": "ip", "value": "192.0.2.9"},
	})

	select {
	case data := <-body:
		var got ModuleEvent
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatalf("json: %v (%s)", err, data)
		}
		if got.Event != "fingerprint.ban" || got.Fields["kind"] != "ip" {
			t.Fatalf("событие = %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("вебхук не получил событие")
	}
}

func TestPublisherModuleEventFiltered(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := newEventPublisher(t, srv.URL, []string{"fingerprint.limit"})
	p.PublishModuleEvent(ModuleEvent{Event: "fingerprint.ban", Timestamp: time.Now()})
	if got := calls.Load(); got != 0 {
		t.Fatalf("хук получил %d событий при пустом events для этого имени", got)
	}
}

func TestModuleEventSinkDelivers(t *testing.T) {
	body := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body <- data
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := newEventPublisher(t, srv.URL, []string{"fingerprint.ban"})
	sink := newModuleEventSink(p)
	defer sink.close()

	sink.PublishEvent("fingerprint.ban", map[string]any{"kind": "ja4"})
	select {
	case data := <-body:
		var got ModuleEvent
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got.Event != "fingerprint.ban" || got.Fields["kind"] != "ja4" {
			t.Fatalf("событие = %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sink не доставил событие")
	}
}

// Остановка прокси дожидается опустошения очереди: хвост событий не теряется.
func TestModuleEventSinkDrainsOnClose(t *testing.T) {
	body := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body <- data
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := newEventPublisher(t, srv.URL, []string{"fingerprint.ban"})
	sink := newModuleEventSink(p)
	sink.PublishEvent("fingerprint.ban", map[string]any{"kind": "ip"})
	sink.close()

	select {
	case data := <-body:
		if len(data) == 0 {
			t.Fatal("пустое событие")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("событие из очереди потеряно при закрытии")
	}
}
