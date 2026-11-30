package config

import "testing"

func TestWebhookEventsOnlyWithoutTrigger(t *testing.T) {
	cfg := &Config{Targets: []TargetConfig{{Name: "t", URL: "http://127.0.0.1:1"}}, Webhooks: []WebhookConfig{{
		Name:       "guard",
		Transport:  TransportWebhook,
		WebhookURL: "https://guard.example/bans",
		Events:     []string{"fingerprint.ban"},
	}}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("хук только с events должен проходить: %v", err)
	}
}

func TestWebhookRequiresTriggerWithoutEvents(t *testing.T) {
	cfg := &Config{Targets: []TargetConfig{{Name: "t", URL: "http://127.0.0.1:1"}}, Webhooks: []WebhookConfig{{
		Name:       "audit",
		Transport:  TransportWebhook,
		WebhookURL: "https://audit.example/events",
	}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("хук без trigger и без events должен отвергаться")
	}
}
