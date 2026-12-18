package main

import (
	"encoding/json"
	"strings"
	"testing"

	v1 "github.com/garethgeorge/backrest/gen/go/v1"
)

// secretConfig returns a config with a secret in every field we know of.
func secretConfig() (*v1.Config, []string) {
	secrets := []string{
		"repo-pass-S3CR3T",
		"AKIAEXAMPLEKEYID",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"restpw-S3CR3T",
		"flagvalue-S3CR3T",
		"discord-token-S3CR3T",
		"gotify-token-S3CR3T",
		"123456:telegram-S3CR3T",
		"slack-path-S3CR3T",
		"$2a$10$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0",
		"ed25519-private-S3CR3T",
		"pairing-secret-S3CR3T",
		"initial-pairing-S3CR3T",
		"curl -H 'X-Token: hookcmd-S3CR3T'",
	}
	cfg := &v1.Config{
		Instance: "home",
		Repos: []*v1.Repo{{
			Id:       "b2",
			Uri:      "rest:https://alice:restpw-S3CR3T@backup.example.com/repo",
			Password: "repo-pass-S3CR3T",
			Env:      []string{"AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEYID", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "RESTIC_FROM_ENV=${MY_VAR}"},
			Flags:    []string{"--option=s3.token=flagvalue-S3CR3T", "--no-lock"},
			Hooks: []*v1.Hook{
				{Conditions: []v1.Hook_Condition{v1.Hook_CONDITION_SNAPSHOT_ERROR}, Action: &v1.Hook_ActionDiscord{ActionDiscord: &v1.Hook_Discord{WebhookUrl: "https://discord.com/api/webhooks/1/discord-token-S3CR3T"}}},
				{Action: &v1.Hook_ActionGotify{ActionGotify: &v1.Hook_Gotify{BaseUrl: "https://gotify.example.com", Token: "gotify-token-S3CR3T"}}},
				{Action: &v1.Hook_ActionTelegram{ActionTelegram: &v1.Hook_Telegram{BotToken: "123456:telegram-S3CR3T", ChatId: "42"}}},
				{Action: &v1.Hook_ActionCommand{ActionCommand: &v1.Hook_Command{Command: "curl -H 'X-Token: hookcmd-S3CR3T'"}}},
			},
		}},
		Plans: []*v1.Plan{{
			Id: "docs", Repo: "b2", Paths: []string{"/home/alice/docs"},
			Hooks: []*v1.Hook{{Action: &v1.Hook_ActionSlack{ActionSlack: &v1.Hook_Slack{WebhookUrl: "https://hooks.slack.com/services/slack-path-S3CR3T"}}}},
		}},
		Auth: &v1.Auth{Users: []*v1.User{{Name: "admin", Password: &v1.User_PasswordBcrypt{PasswordBcrypt: "$2a$10$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0"}}}},
		Multihost: &v1.Multihost{
			Identity:      &v1.PrivateKey{Keyid: "k", Ed25519Priv: "ed25519-private-S3CR3T"},
			PairingTokens: []*v1.Multihost_PairingToken{{Secret: "pairing-secret-S3CR3T"}},
			KnownHosts:    []*v1.Multihost_Peer{{InstanceId: "nas", InstanceUrl: "https://nas.lan", InitialPairingSecret: "initial-pairing-S3CR3T"}},
		},
	}
	return cfg, secrets
}

func TestConfigViewHasNoSecrets(t *testing.T) {
	cfg, secrets := secretConfig()
	b, err := json.Marshal(newConfigView(cfg, viewOpts{}))
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("config view leaks %q:\n%s", s, out)
		}
	}
	for _, want := range []string{`"id":"b2"`, `"hasPassword":true`, "AWS_SECRET_ACCESS_KEY", "--no-lock", "https://discord.com/" + redacted, `"chatId":"42"`, "/home/alice/docs", `"admin"`, "rest:https://alice:" + redacted + "@backup.example.com/repo"} {
		if !strings.Contains(out, want) {
			t.Errorf("config view missing %q:\n%s", want, out)
		}
	}
}

func TestShowHookCommands(t *testing.T) {
	cfg, _ := secretConfig()
	b, _ := json.Marshal(newConfigView(cfg, viewOpts{showHookCommands: true}))
	if !strings.Contains(string(b), "hookcmd-S3CR3T") {
		t.Error("expected hook command to be shown when opted in")
	}
}

func TestScrubberRemovesConfigSecrets(t *testing.T) {
	cfg, secrets := secretConfig()
	s := NewScrubber()
	s.Update(cfg)
	log := "restic failed: " + strings.Join(secrets, " | ")
	out := s.Scrub(log)
	for _, sec := range secrets {
		if sec == "curl -H 'X-Token: hookcmd-S3CR3T'" {
			continue // hook commands are not secrets by themselves
		}
		if strings.Contains(out, sec) {
			t.Errorf("scrubbed output still contains %q: %s", sec, out)
		}
	}
	if !strings.Contains(out, "restic failed:") {
		t.Errorf("scrubber removed too much: %s", out)
	}
}

func TestScrubberPatterns(t *testing.T) {
	s := NewScrubber("backrest-login-pw")
	cases := map[string]string{
		"Fatal: unable to open rest:https://bob:hunter2@host/repo": "hunter2",
		"env: RESTIC_PASSWORD=abc123xyz":                           "abc123xyz",
		"B2_ACCOUNT_KEY... AWS_SECRET_ACCESS_KEY='zzz top'":        "zzz top",
		"Authorization: Bearer eyJhbGciOi.payload.sig":             "eyJhbGciOi",
		"login with backrest-login-pw":                             "backrest-login-pw",
	}
	for in, secret := range cases {
		if out := s.Scrub(in); strings.Contains(out, secret) {
			t.Errorf("Scrub(%q) = %q, still contains %q", in, out, secret)
		}
	}
	if got := s.Scrub("snapshot 1a2b3c saved, 10 files"); got != "snapshot 1a2b3c saved, 10 files" {
		t.Errorf("benign text altered: %q", got)
	}
}

func TestEnvRefsAreKept(t *testing.T) {
	if got := redactFlagValue("--password-file=${PW_FILE}"); got != "--password-file=${PW_FILE}" {
		t.Errorf("env ref should be kept, got %q", got)
	}
	if got := redactFlagValue("-o s3.secret=x"); got != "-o "+redacted {
		t.Errorf("got %q", got)
	}
	if got := urlOrigin("${DISCORD_URL}"); got != "${DISCORD_URL}" {
		t.Errorf("got %q", got)
	}
}
