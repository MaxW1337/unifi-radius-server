package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mwittenburg/unifi-radius-server/pkg/database"
	"github.com/mwittenburg/unifi-radius-server/pkg/models"
)

func TestDeduplicator(t *testing.T) {
	d := NewDeduplicator(100 * time.Millisecond)

	key := "pending:AA:BB:CC:DD:EE:FF"

	// First alert should be permitted
	if !d.ShouldSend(key) {
		t.Error("Expected first alert to be permitted")
	}

	// Immediate repeat should be suppressed
	if d.ShouldSend(key) {
		t.Error("Expected immediate repeat alert to be suppressed by deduplicator")
	}

	// Wait for cooldown
	time.Sleep(120 * time.Millisecond)

	// After cooldown, should be permitted again
	if !d.ShouldSend(key) {
		t.Error("Expected alert to be permitted after cooldown")
	}
}

func TestHomeAssistantClient(t *testing.T) {
	var receivedPayload map[string]interface{}

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("Expected POST, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Expected application/json, got %s", r.Header.Get("Content-Type"))
		}
		_ = json.NewDecoder(r.Body).Decode(&receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer mockServer.Close()

	ha, err := NewHomeAssistantClient(mockServer.URL)
	if err != nil {
		t.Fatalf("NewHomeAssistantClient failed: %v", err)
	}

	vlan := 20
	ev := NotificationEvent{
		Type:           EventPendingDevice,
		Title:          "Neues Gerät",
		Message:        "Bitte freigeben",
		ClientMAC:      "11:22:33:44:55:66",
		VLANID:         &vlan,
		EnrichedVendor: "Raspberry Pi Foundation",
		Timestamp:      time.Now(),
	}

	err = ha.SendEvent(context.Background(), ev)
	if err != nil {
		t.Fatalf("SendEvent failed: %v", err)
	}

	if receivedPayload["event"] != "unifi_radius_pending" {
		t.Errorf("Expected event unifi_radius_pending, got %v", receivedPayload["event"])
	}
	if receivedPayload["client_mac"] != "11:22:33:44:55:66" {
		t.Errorf("Expected client_mac 11:22:33:44:55:66, got %v", receivedPayload["client_mac"])
	}
}

func TestTelegramAuthorizationAndCommands(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("Open DB failed: %v", err)
	}
	defer db.Close()

	// Pre-populate client
	vlan := 1
	c := &models.Client{
		MACAddress: "AA:BB:CC:DD:EE:01",
		Status:     models.ClientStatusPending,
		VLANID:     &vlan,
	}
	_ = db.CreateClient(c)

	tg, err := NewTelegramClient("dummy_token", "12345,67890", db, nil)
	if err != nil {
		t.Fatalf("NewTelegramClient failed: %v", err)
	}

	// 1. Authorization check
	if !tg.IsAuthorized(12345) {
		t.Error("Expected 12345 to be authorized")
	}
	if !tg.IsAuthorized(67890) {
		t.Error("Expected 67890 to be authorized")
	}
	if tg.IsAuthorized(99999) {
		t.Error("Expected 99999 to be UNauthorized")
	}

	// 2. Test callback button approval
	tg.handleCallback(context.Background(), "cb_1", 0, 0, "app|AA:BB:CC:DD:EE:01|10")

	updated, err := db.GetClientByMAC("AA:BB:CC:DD:EE:01")
	if err != nil || updated == nil {
		t.Fatalf("Failed to fetch updated client: %v", err)
	}
	if updated.Status != models.ClientStatusActive {
		t.Errorf("Expected status active, got %s", updated.Status)
	}
	if updated.VLANID == nil || *updated.VLANID != 10 {
		t.Errorf("Expected VLAN 10, got %v", updated.VLANID)
	}

	// 3. Test callback button block
	tg.handleCallback(context.Background(), "cb_2", 0, 0, "blk|AA:BB:CC:DD:EE:01")
	blocked, _ := db.GetClientByMAC("AA:BB:CC:DD:EE:01")
	if blocked.Status != models.ClientStatusDisabled {
		t.Errorf("Expected status disabled, got %s", blocked.Status)
	}
}

func TestBotOnClientChangedAndPendingButtons(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("Open DB failed: %v", err)
	}
	defer db.Close()

	_ = db.ReplaceVLANs([]models.VLAN{
		{VLANID: 1, Name: "Default"},
		{VLANID: 20, Name: "IoT", Subnet: "192.168.20.0/24"},
		{VLANID: 30, Name: "Work"},
	})

	defVLAN := 1
	_ = db.CreateClient(&models.Client{
		MACAddress: "AA:BB:CC:DD:EE:02",
		Status:     models.ClientStatusPending,
		VLANID:     &defVLAN,
	})

	reloadCalls := 0
	tg, err := NewTelegramClient("dummy_token", "12345", db, nil)
	if err != nil {
		t.Fatalf("NewTelegramClient failed: %v", err)
	}
	tg.SetOnClientChanged(func() { reloadCalls++ })

	// Approve with VLAN 20 via Telegram callback
	tg.handleCallback(context.Background(), "cb_app", 0, 0, "app|AA:BB:CC:DD:EE:02|20")
	if reloadCalls != 1 {
		t.Errorf("Expected onClientChanged to be called once on Telegram approve, got %d", reloadCalls)
	}
	c, _ := db.GetClientByMAC("AA:BB:CC:DD:EE:02")
	if c.Status != models.ClientStatusActive || c.VLANID == nil || *c.VLANID != 20 {
		t.Fatalf("Expected active client in VLAN 20, got status=%s vlan=%v", c.Status, c.VLANID)
	}

	// Change VLAN via /vlan command
	tg.handleCommand(context.Background(), 12345, "/vlan AA:BB:CC:DD:EE:02 30")
	if reloadCalls != 2 {
		t.Errorf("Expected onClientChanged to be called on /vlan, got %d", reloadCalls)
	}
	c, _ = db.GetClientByMAC("AA:BB:CC:DD:EE:02")
	if c.VLANID == nil || *c.VLANID != 30 {
		t.Fatalf("Expected VLAN 30 after /vlan, got %v", c.VLANID)
	}

	// Discord select menu approval
	_ = db.CreateClient(&models.Client{
		MACAddress: "AA:BB:CC:DD:EE:03",
		Status:     models.ClientStatusPending,
		VLANID:     &defVLAN,
	})
	dc, err := NewDiscordClient("dummy_token", "chan1", db, nil)
	if err != nil {
		t.Fatalf("NewDiscordClient failed: %v", err)
	}
	dcReloadCalls := 0
	dc.SetOnClientChanged(func() { dcReloadCalls++ })

	rawInteraction := []byte(`{"id":"1","token":"tok","type":3,"channel_id":"chan1","data":{"custom_id":"selvlan|AA:BB:CC:DD:EE:03","values":["20"]}}`)
	dc.handleInteraction(rawInteraction)
	if dcReloadCalls != 1 {
		t.Errorf("Expected Discord onClientChanged to be called once on selvlan, got %d", dcReloadCalls)
	}
	c3, _ := db.GetClientByMAC("AA:BB:CC:DD:EE:03")
	if c3.Status != models.ClientStatusActive || c3.VLANID == nil || *c3.VLANID != 20 {
		t.Fatalf("Expected Discord approved client active in VLAN 20, got status=%s vlan=%v", c3.Status, c3.VLANID)
	}
}

func TestDiscordPendingMessageIncludesVLANSelectMenu(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("Open DB failed: %v", err)
	}
	defer db.Close()

	_ = db.ReplaceVLANs([]models.VLAN{
		{VLANID: 1, Name: "Default"},
		{VLANID: 20, Name: "IoT", Subnet: "192.168.20.0/24"},
	})

	var captured map[string]interface{}
	mockDiscord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.WriteHeader(http.StatusOK)
	}))
	defer mockDiscord.Close()

	dc, _ := NewDiscordClient("dummy_token", "chan1", db, nil)
	dc.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			reqCopy := req.Clone(req.Context())
			reqCopy.URL.Scheme = "http"
			reqCopy.URL.Host = mockDiscord.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(reqCopy)
		}),
	}

	vlan := 1
	ev := NotificationEvent{
		Type:      EventPendingDevice,
		Title:     "Neues Gerät",
		Message:   "Test",
		ClientMAC: "AA:BB:CC:DD:EE:04",
		VLANID:    &vlan,
		Timestamp: time.Now(),
	}
	if err := dc.SendEmbedMessage(context.Background(), ev); err != nil {
		t.Fatalf("SendEmbedMessage failed: %v", err)
	}

	components, ok := captured["components"].([]interface{})
	if !ok || len(components) != 2 {
		t.Fatalf("Expected 2 Discord action rows (select menu + buttons), got %#v", captured["components"])
	}
	firstRow := components[0].(map[string]interface{})
	rowComps := firstRow["components"].([]interface{})
	selectMenu := rowComps[0].(map[string]interface{})
	if int(selectMenu["type"].(float64)) != 3 {
		t.Errorf("Expected String Select Menu (type 3), got %v", selectMenu["type"])
	}
	if selectMenu["custom_id"] != "selvlan|AA:BB:CC:DD:EE:04" {
		t.Errorf("Unexpected custom_id: %v", selectMenu["custom_id"])
	}
	opts := selectMenu["options"].([]interface{})
	if len(opts) != 2 {
		t.Errorf("Expected 2 VLAN options, got %d", len(opts))
	}
	for _, rawOpt := range opts {
		opt := rawOpt.(map[string]interface{})
		if def, exists := opt["default"]; exists && def == true {
			t.Errorf("Select menu option %v should not set default=true so placeholder shows", opt["value"])
		}
	}
}

func TestDiscordApproveUpdatesOriginalMessageAndClearsComponents(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("Open DB failed: %v", err)
	}
	defer db.Close()

	_ = db.ReplaceVLANs([]models.VLAN{
		{VLANID: 1, Name: "Default"},
		{VLANID: 20, Name: "IoT"},
	})
	defVLAN := 1
	_ = db.CreateClient(&models.Client{
		MACAddress: "AA:BB:CC:DD:EE:05",
		Status:     models.ClientStatusPending,
		VLANID:     &defVLAN,
	})

	var callbackPayload map[string]interface{}
	mockDiscord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&callbackPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer mockDiscord.Close()

	dc, _ := NewDiscordClient("dummy_token", "chan1", db, nil)
	dc.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			reqCopy := req.Clone(req.Context())
			reqCopy.URL.Scheme = "http"
			reqCopy.URL.Host = mockDiscord.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(reqCopy)
		}),
	}

	dc.handleInteraction([]byte(`{"id":"1","token":"tok","type":3,"channel_id":"chan1","data":{"custom_id":"selvlan|AA:BB:CC:DD:EE:05","values":["20"]}}`))

	if int(callbackPayload["type"].(float64)) != 7 {
		t.Errorf("Expected Discord callback type 7 (UPDATE_MESSAGE), got %v", callbackPayload["type"])
	}
	dataObj, ok := callbackPayload["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected data object in callback payload, got %#v", callbackPayload)
	}
	comps, ok := dataObj["components"].([]interface{})
	if !ok || len(comps) != 0 {
		t.Errorf("Expected empty components slice to clear stale approve button, got %#v", dataObj["components"])
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type mockReconnector struct {
	ch chan string
}

func (m *mockReconnector) ReconnectClient(mac string) error {
	m.ch <- mac
	return nil
}

func TestBotReconnectCommandsAndAutoDisconnect(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("Open DB failed: %v", err)
	}
	defer db.Close()

	_ = db.ReplaceVLANs([]models.VLAN{
		{VLANID: 20, Name: "IoT"},
		{VLANID: 30, Name: "Office"},
	})
	settings, _ := db.GetSettings()
	settings.AutoDisconnectOnChange = true
	_ = db.UpdateSettings(settings)

	vlan20 := 20
	_ = db.CreateClient(&models.Client{
		MACAddress:      "AA:BB:CC:DD:EE:10",
		Status:          models.ClientStatusPending,
		VLANID:          &vlan20,
		UniFiName:       "LivingRoom-TV",
		UniFiSwitchName: "USW-Pro-24",
		UniFiSwitchPort: "5",
	})

	rec := &mockReconnector{ch: make(chan string, 10)}
	var sentMessages []string
	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if txt, ok := payload["text"].(string); ok {
			sentMessages = append(sentMessages, txt)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mockTG.Close()

	tg, err := NewTelegramClient("dummy_token", "12345", db, nil)
	if err != nil {
		t.Fatalf("NewTelegramClient failed: %v", err)
	}
	tg.SetClientReconnector(rec)
	tg.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			reqCopy := req.Clone(req.Context())
			reqCopy.URL.Scheme = "http"
			reqCopy.URL.Host = mockTG.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(reqCopy)
		}),
	}

	waitKick := func(label string, expected string) {
		t.Helper()
		select {
		case got := <-rec.ch:
			if got != expected {
				t.Errorf("%s: expected kick for %s, got %s", label, expected, got)
			}
		case <-time.After(1 * time.Second):
			t.Errorf("%s: timed out waiting for ReconnectClient(%s)", label, expected)
		}
	}

	// 1. Telegram approve triggers auto-reconnect
	tg.handleCallback(context.Background(), "cb1", 0, 0, "app|AA:BB:CC:DD:EE:10|20")
	waitKick("telegram app", "AA:BB:CC:DD:EE:10")

	// 2. Telegram /clients lists active client with VLAN name and switch/port
	sentMessages = nil
	tg.handleCommand(context.Background(), 12345, "/clients")
	if len(sentMessages) == 0 {
		t.Fatal("Expected /clients to send a message")
	}
	msg := sentMessages[0]
	for _, want := range []string{"AA:BB:CC:DD:EE:10", "VLAN 20 (IoT)", "LivingRoom-TV", "USW-Pro-24", "Port 5"} {
		if !containsString(msg, want) {
			t.Errorf("/clients message missing %q; got:\n%s", want, msg)
		}
	}

	// 3. Telegram /kick triggers real ReconnectClient
	tg.handleCommand(context.Background(), 12345, "/kick aa-bb-cc-dd-ee-10")
	waitKick("telegram /kick", "AA:BB:CC:DD:EE:10")

	// 4. Telegram kck button triggers real ReconnectClient
	tg.handleCallback(context.Background(), "cb2", 0, 0, "kck|AA:BB:CC:DD:EE:10")
	waitKick("telegram kck", "AA:BB:CC:DD:EE:10")

	// 5. Telegram /vlan triggers auto-reconnect
	tg.handleCommand(context.Background(), 12345, "/vlan AA:BB:CC:DD:EE:10 30")
	waitKick("telegram /vlan", "AA:BB:CC:DD:EE:10")

	// 6. AutoDisconnectOnChange=false suppresses auto-reconnect on /vlan
	settings.AutoDisconnectOnChange = false
	_ = db.UpdateSettings(settings)
	tg.handleCommand(context.Background(), 12345, "/vlan AA:BB:CC:DD:EE:10 20")
	select {
	case got := <-rec.ch:
		t.Errorf("Expected no auto-reconnect when disabled, got %s", got)
	case <-time.After(150 * time.Millisecond):
	}

	// 7. Discord kck button triggers real ReconnectClient even when AutoDisconnectOnChange=false
	dc, _ := NewDiscordClient("dummy_token", "chan1", db, nil)
	dc.SetClientReconnector(rec)
	dc.handleInteraction([]byte(`{"id":"1","token":"tok","type":3,"channel_id":"chan1","data":{"custom_id":"kck|aa:bb:cc:dd:ee:10"}}`))
	waitKick("discord kck", "AA:BB:CC:DD:EE:10")

	// 8. Discord selvlan triggers auto-reconnect when AutoDisconnectOnChange=true
	settings.AutoDisconnectOnChange = true
	_ = db.UpdateSettings(settings)
	dc.handleInteraction([]byte(`{"id":"2","token":"tok","type":3,"channel_id":"chan1","data":{"custom_id":"selvlan|AA:BB:CC:DD:EE:10","values":["30"]}}`))
	waitKick("discord selvlan", "AA:BB:CC:DD:EE:10")
}

func TestServiceBaseURL(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("Open DB failed: %v", err)
	}
	defer db.Close()

	svc := NewService(db, nil, nil)

	// Default fallback uses WebPort
	settings, _ := db.GetSettings()
	settings.WebPort = 8443
	settings.ExternalURL = ""
	_ = db.UpdateSettings(settings)
	if got := svc.baseURL(); got != "http://localhost:8443" {
		t.Errorf("Expected http://localhost:8443, got %q", got)
	}

	// Configured ExternalURL strips trailing slash
	settings.ExternalURL = "https://radius.home.lan:9182/"
	_ = db.UpdateSettings(settings)
	if got := svc.baseURL(); got != "https://radius.home.lan:9182" {
		t.Errorf("Expected https://radius.home.lan:9182, got %q", got)
	}
}

func containsString(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
