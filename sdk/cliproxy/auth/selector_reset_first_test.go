package auth

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func weeklyResetAuth(id string, reset time.Time) *Auth {
	auth := &Auth{ID: id, Provider: "claude", Status: StatusActive}
	if !reset.IsZero() {
		auth.Quota.Signals = map[string]string{weeklyResetSignal: strconv.FormatInt(reset.Unix(), 10)}
	}
	return auth
}

func TestResetFirstSelectorPick(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, tc := range []struct {
		name  string
		auths []*Auth
		want  string
	}{
		{"soonest weekly reset wins", []*Auth{
			weeklyResetAuth("a", now.Add(72*time.Hour)),
			weeklyResetAuth("b", now.Add(6*time.Hour)),
			weeklyResetAuth("c", now.Add(24*time.Hour)),
		}, "b"},
		{"unknown reset is probed first", []*Auth{
			weeklyResetAuth("a", now.Add(6*time.Hour)),
			weeklyResetAuth("b", time.Time{}),
		}, "b"},
		{"past reset is probed first", []*Auth{
			weeklyResetAuth("a", now.Add(6*time.Hour)),
			weeklyResetAuth("b", now.Add(-time.Minute)),
		}, "b"},
		{"ties keep ID order", []*Auth{
			weeklyResetAuth("b", now.Add(6*time.Hour)),
			weeklyResetAuth("a", now.Add(6*time.Hour)),
		}, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (&ResetFirstSelector{}).Pick(context.Background(), "claude", "", cliproxyexecutor.Options{}, tc.auths)
			if err != nil {
				t.Fatalf("Pick() error = %v", err)
			}
			if got.ID != tc.want {
				t.Fatalf("Pick() = %q, want %q", got.ID, tc.want)
			}
		})
	}
}

func TestResetFirstKeepsSessionAffinity(t *testing.T) {
	ctx := context.Background()
	provider := "reset-first-affinity"
	model := "reset-first-model"
	now := time.Now()

	manager := NewManager(nil, nil, nil)
	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &ResetFirstSelector{}, TTL: time.Hour})
	defer affinity.Stop()
	manager.SetSelector(affinity)
	manager.RegisterExecutor(schedulerTestExecutor{provider: provider})

	soon, later := weeklyResetAuth(provider+"-soon", now.Add(6*time.Hour)), weeklyResetAuth(provider+"-later", now.Add(72*time.Hour))
	for _, auth := range []*Auth{soon, later} {
		auth.Provider = provider
		if _, err := manager.Register(WithSkipPersist(ctx), auth); err != nil {
			t.Fatalf("Register(%s): %v", auth.ID, err)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	}
	pick := func(session string) string {
		t.Helper()
		auth, _, err := manager.pickNext(ctx, provider, model, cliproxyexecutor.Options{Metadata: map[string]any{
			cliproxyexecutor.DerivedSessionIDMetadataKey: session,
		}}, nil)
		if err != nil {
			t.Fatalf("pickNext: %v", err)
		}
		return auth.ID
	}

	if got := pick("first"); got != soon.ID {
		t.Fatalf("new session = %q, want soonest reset %q", got, soon.ID)
	}
	sooner := later.Clone()
	sooner.Quota.Signals = map[string]string{weeklyResetSignal: strconv.FormatInt(now.Add(time.Hour).Unix(), 10)}
	if _, err := manager.Update(WithSkipPersist(ctx), sooner); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := pick("first"); got != soon.ID {
		t.Fatalf("bound session = %q, want sticky %q", got, soon.ID)
	}
	if got := pick("second"); got != later.ID {
		t.Fatalf("new session after reorder = %q, want %q", got, later.ID)
	}
}
