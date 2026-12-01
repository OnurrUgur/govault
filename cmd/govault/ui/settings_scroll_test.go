package ui

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestSettingsPreservesScrollOnInteraction(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	host := &fakeAgentHost{}
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{
			SleepLockSupported: true,
			SSHAgent:           host,
		})
		m.Route.Set(RouteSettings)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 600))

	scrollView := func() *nsgotest.View {
		t.Helper()
		return app.Find("id:settings-view")
	}

	initialScrollID := scrollView().ID

	scrollTo := func(y core.Points) {
		t.Helper()
		app.ScrollTo("id:settings-view", core.Point{Y: y})
		app.Settle()
		if got := scrollView().Offset.Y; got != y {
			t.Fatalf("scrollTo(%v) offset = %v (content height=%v, view height=%v)",
				y, got, scrollView().Content.Height, scrollView().Bounds().Size.Height)
		}
	}

	assertKept := func(action string, wantY core.Points) {
		t.Helper()
		sv := scrollView()
		if sv.ID != initialScrollID {
			t.Fatalf("after %s: settings scroll view was remounted (id %d -> %d)", action, initialScrollID, sv.ID)
		}
		if sv.Offset.Y != wantY {
			t.Fatalf("after %s: scroll offset = %v, want %v", action, sv.Offset.Y, wantY)
		}
	}

	// 1. Toggle a switch in Security ("Lock on sleep").
	scrollTo(400)
	app.Press("id:settings-lock-on-sleep")
	app.Settle()
	assertKept("toggling settings-lock-on-sleep", 400)

	// 2. Toggle SSH agent ON (expands dynamic section below the fold).
	scrollTo(400)
	app.Press("id:settings-ssh-agent")
	app.Settle()
	assertKept("enabling settings-ssh-agent", 400)

	// 3. Toggle SSH follow-vault while scrolled down; neither the scroll view
	// nor the SSH agent switch itself should remount.
	sshSwitchID := app.Find("id:settings-ssh-agent").ID
	scrollTo(450)
	app.Press("id:settings-ssh-follow-vault")
	app.Settle()
	assertKept("toggling settings-ssh-follow-vault", 450)
	if gotID := app.Find("id:settings-ssh-agent").ID; gotID != sshSwitchID {
		t.Fatalf("after toggling settings-ssh-follow-vault: ssh agent switch remounted (id %d -> %d)", sshSwitchID, gotID)
	}

	// 4. Toggle Privacy switch ("Show website icons").
	scrollTo(500)
	app.Press("id:settings-show-favicons")
	app.Settle()
	assertKept("toggling settings-show-favicons", 500)

	// 5. Change Auto-lock Select dropdown while scrolled down.
	scrollTo(350)
	app.Press("id:settings-autolock")
	app.Settle()
	app.Press("id:settings-autolock-4") // "Never"
	app.Settle()
	assertKept("changing settings-autolock", 350)
	if got := m.Prefs.Get().AutoLockMinutes; got != 0 {
		t.Fatalf("AutoLockMinutes = %d, want 0", got)
	}

	// 6. Change Clipboard clear Select dropdown while scrolled down.
	scrollTo(500)
	app.Press("id:settings-clipboard-clear")
	app.Settle()
	app.Press("id:settings-clipboard-clear-0") // "After 15 seconds"
	app.Settle()
	assertKept("changing settings-clipboard-clear", 500)
	if got := m.Prefs.Get().ClipboardClearSeconds; got != 15 {
		t.Fatalf("ClipboardClearSeconds = %d, want 15", got)
	}

	// 7. Toggle Tray / Menu Bar switches while scrolled down.
	scrollTo(500)
	app.Press("id:settings-show-tray")
	app.Settle()
	assertKept("toggling settings-show-tray", 500)

	app.Press("id:settings-launch-at-login")
	app.Settle()
	assertKept("toggling settings-launch-at-login", 500)

	// 8. Change Appearance while scrolled down.
	scrollTo(420)
	app.Post(func() { m.SetAppearance("dark") })
	app.Settle()
	assertKept("changing appearance", 420)

	// 9. Update biometric availability & protection while scrolled down.
	scrollTo(420)
	app.Post(func() {
		m.BiometricKind.Set(core.BiometricFingerprint)
		m.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.BiometricEnabled = true
			return p
		})
		m.BiometricHardware.Set(true)
	})
	app.Settle()
	assertKept("enabling biometric settings", 420)

	// 10. Scroll to the very bottom, then disable SSH agent so content height shrinks.
	// Scroll offset must stay within the new valid bounds without resetting to top.
	sv := scrollView()
	maxBefore := sv.Content.Height - sv.Bounds().Size.Height
	if maxBefore <= 0 {
		t.Fatalf("settings view not scrollable: content=%v view=%v", sv.Content.Height, sv.Bounds().Size.Height)
	}
	scrollTo(maxBefore)
	app.Post(func() { m.SetSSHAgentEnabled(false) })
	app.Settle()
	sv = scrollView()
	if sv.ID != initialScrollID {
		t.Fatalf("after disabling SSH agent: settings scroll view was remounted (id %d -> %d)", initialScrollID, sv.ID)
	}
	maxAfter := sv.Content.Height - sv.Bounds().Size.Height
	if maxAfter >= maxBefore {
		t.Fatalf("expected content height to shrink when disabling SSH agent: before=%v after=%v", maxBefore, maxAfter)
	}
	if sv.Offset.Y <= 0 || sv.Offset.Y > maxAfter {
		t.Fatalf("after shrinking content: scroll offset = %v, want in (0, %v]", sv.Offset.Y, maxAfter)
	}
}

func TestSettingsDirectMountInDynamicDoesNotSubscribePrefs(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	var m *AppModel
	builds := 0
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		cx.SetTheme(GovaultTheme())
		m = NewAppModel(cx, svc, PlatformHooks{SleepLockSupported: true})
		return core.Dynamic(func(cx *core.Scope) core.Node {
			builds++
			return SettingsView(cx, m)
		})
	}, nsgotest.Size(1100, 600))

	if builds != 1 {
		t.Fatalf("initial builds = %d, want 1", builds)
	}
	app.ScrollTo("id:settings-view", core.Point{Y: 300})
	app.Settle()

	app.Press("id:settings-lock-on-sleep")
	app.Settle()
	if builds != 1 {
		t.Fatalf("SettingsView rebuilt %d times after toggling pref; RefreshBiometricProtection subscribed enclosing Dynamic", builds)
	}
	if got := app.Find("id:settings-view").Offset.Y; got != 300 {
		t.Fatalf("scroll offset = %v, want 300", got)
	}
}
