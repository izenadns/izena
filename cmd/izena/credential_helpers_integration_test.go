//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
)

// The ingress routes issuance and bearer reads to different processes. OAuth
// exchanges and bearer requests use a separate client without a cookie jar.
func testAPICredentials(t *testing.T, ctx context.Context, browser *http.Client, origin string, session api.Session) {
	t.Helper()
	client := &http.Client{Transport: browser.Transport, CheckRedirect: browser.CheckRedirect}
	send := func(c *http.Client, req *http.Request, want int) string {
		t.Helper()
		res, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed", req.Method, req.URL.Path)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			var problem api.Problem
			_ = json.Unmarshal(body, &problem)
			t.Fatalf("%s %s returned %d (%s), want %d", req.Method, req.URL.Path, res.StatusCode, problem.Code, want)
		}
		if !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("%s response cacheable", req.URL.Path)
		}
		if want == 204 && len(body) != 0 {
			t.Fatal("unexpected response body")
		}
		return string(body)
	}
	request := func(method, path, data string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if data != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		return req
	}
	web := func(method, path, data string, want int) string {
		t.Helper()
		req := request(method, path, data)
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", session.CsrfToken)
		return send(browser, req, want)
	}
	bearer := func(raw, method, path, data string, want int) string {
		t.Helper()
		req := request(method, path, data)
		req.Header.Set("Authorization", "Bearer "+raw)
		return send(client, req, want)
	}
	exchange := func(id uuid.UUID, clientID, endpoint string, secret, initial *string) string {
		t.Helper()
		if id == uuid.Nil || clientID != "izena-machine-"+id.String() || endpoint != origin+"/token" || secret == nil || *secret == "" || initial == nil || *initial == "" {
			t.Fatal("incomplete OAuth credential")
		}
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {*secret}}
		req := request("POST", "/token", form.Encode())
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		var issued struct {
			AccessToken string `json:"access_token"`
		}
		if json.Unmarshal([]byte(send(client, req, 200)), &issued) != nil || issued.AccessToken == "" {
			t.Fatal("empty client credentials exchange")
		}
		return issued.AccessToken
	}
	checkMetadata := func(body string, id uuid.UUID, secret, raw string) {
		t.Helper()
		if !strings.Contains(body, id.String()) || strings.Contains(body, "client_secret") || strings.Contains(body, secret) || strings.Contains(body, raw) || strings.Contains(body, `"token"`) {
			t.Fatal("credential list omitted metadata or repeated a secret")
		}
	}
	const personal = "/api/v1/users/me/tokens"
	const accounts = "/api/v1/service-accounts"
	const admins = "/api/v1/system/administrators"
	const cli = `{"name":"CLI","grants":[]}`
	const bot = `{"name":"Automation"}`
	send(browser, request("POST", personal, cli), 403)
	var userToken api.PersonalTokenCreation
	if json.Unmarshal([]byte(web("POST", personal, cli, 201)), &userToken) != nil || userToken.UserId != session.UserId || userToken.Grants == nil || len(userToken.Grants) != 0 {
		t.Fatal("personal credential not bound to the browser user")
	}
	userRaw := exchange(userToken.Id, userToken.ClientId, userToken.TokenEndpoint, userToken.ClientSecret, userToken.Token)
	listed := web("GET", personal, "", 200)
	checkMetadata(listed, userToken.Id, *userToken.ClientSecret, *userToken.Token)
	var personalTokens []api.PersonalToken
	if json.Unmarshal([]byte(listed), &personalTokens) != nil || len(personalTokens) != 1 {
		t.Fatal("expected the issued personal token in the list")
	}
	if token := personalTokens[0]; token.Id != userToken.Id || token.UserId != session.UserId || token.Grants == nil || len(token.Grants) != 0 {
		t.Fatal("listed personal token lost its owner or empty grants array")
	}
	// Personal tokens authenticate but never inherit global administrator grants.
	bearer(*userToken.Token, "GET", accounts, "", 403)
	bearer(userRaw, "GET", admins, "", 403)
	bearer(userRaw, "GET", "/api/v1/audit-events", "", 403)
	bearer(userRaw, "GET", "/api/v1/audit-filter-choices?dimension=actor", "", 403)
	userPath := personal + "/" + userToken.Id.String()
	const environments = "/api/v1/environments"
	allowed := decodeResponse[api.Environment](t, []byte(web("POST", environments, `{"name":"Alpha"}`, 201))).Id.String()
	hidden := decodeResponse[api.Environment](t, []byte(web("POST", environments, `{"name":"Beta"}`, 201))).Id.String()
	// Filtering must happen before the page limit, even when the hidden ID sorts first.
	if allowed < hidden {
		allowed, hidden = hidden, allowed
	}
	visiblePath, hiddenPath := environments+"/"+allowed, environments+"/"+hidden
	bearer(userRaw, "GET", hiddenPath, "", 200)
	web("PUT", userPath+"/grants", `{"grants":[{"environment_id":"`+allowed+`","role":"viewer"}]}`, 200)
	visible := decodeResponse[api.Environment](t, []byte(bearer(userRaw, "GET", visiblePath, "", 200)))
	if visible.Role == nil || *visible.Role != api.EnvironmentRoleViewer {
		t.Fatal("personal token exceeded its role on the environment detail")
	}
	bearer(userRaw, "GET", visiblePath+"/census", "", 200)
	bearer(userRaw, "GET", visiblePath+"/audit-events", "", 200)
	bearer(userRaw, "GET", hiddenPath, "", 404)
	environmentPage := decodeResponse[api.EnvironmentPage](t, []byte(bearer(userRaw, "GET", environments+"?limit=1", "", 200)))
	if environmentPage.Total != 1 || len(environmentPage.Items) != 1 || environmentPage.Items[0].Id.String() != allowed || environmentPage.Items[0].Role == nil || *environmentPage.Items[0].Role != api.EnvironmentRoleViewer {
		t.Fatal("wrong personal token visibility before pagination")
	}
	web("PUT", userPath+"/grants", `{"grants":[]}`, 200)
	bearer(userRaw, "GET", hiddenPath, "", 200)
	web("DELETE", visiblePath, "", 204)
	web("DELETE", hiddenPath, "", 204)
	web("POST", userPath+"/disable", "", 200)
	bearer(userRaw, "GET", accounts, "", 401)
	web("POST", userPath+"/enable", "", 200)
	bearer(userRaw, "GET", accounts, "", 403)
	web("DELETE", userPath, "", 204)
	bearer(userRaw, "GET", accounts, "", 401)
	web("DELETE", userPath, "", 404)

	var account api.GlobalServiceAccount
	if json.Unmarshal([]byte(web("POST", accounts, bot, 201)), &account) != nil || account.Id == uuid.Nil || account.Name != "Automation" {
		t.Fatal("missing service account")
	}
	web("POST", accounts, bot, 409)
	accountPath := accounts + "/" + account.Id.String()
	grant := admins + "/service_account/" + account.Id.String()
	web("PATCH", accountPath, `{"description":"deployment"}`, 200)
	if !strings.Contains(web("GET", accounts+"?search=DEPLOY&limit=1", "", 200), account.Id.String()) {
		t.Fatal("service account search ignored description")
	}
	web("GET", accounts+"/"+uuid.Nil.String()+"/tokens", "", 400)
	tokens := accountPath + "/tokens"
	var created api.APITokenCreation
	if json.Unmarshal([]byte(web("POST", tokens, `{"name":"agent"}`, 201)), &created) != nil || created.ServiceAccountId != account.Id {
		t.Fatal("service credential has wrong owner")
	}
	tokenPath := tokens + "/" + created.Id.String()
	raw := exchange(created.Id, created.ClientId, created.TokenEndpoint, created.ClientSecret, created.Token)
	checkMetadata(web("GET", tokens, "", 200), created.Id, *created.ClientSecret, *created.Token)
	bearer(raw, "GET", admins, "", 403)
	web("PUT", grant, "", 204)
	web("PUT", grant, "", 204)
	if !strings.Contains(bearer(*created.Token, "GET", admins, "", 200), account.Id.String()) {
		t.Fatal("missing live service account grant")
	}
	bearer(raw, "GET", accounts, "", 200)
	bearer(raw, "GET", "/api/v1/audit-events", "", 200)
	bearer(raw, "GET", "/api/v1/audit-filter-choices?dimension=actor", "", 200)
	bearer(raw, "PATCH", accountPath, `{"description":"updated by credential"}`, 200)
	// The owner is the service account, independent of which credential it used.
	environment := decodeResponse[api.Environment](t, []byte(bearer(raw, "POST", environments, `{"name":"Automation"}`, 201)))
	environmentPath := environments + "/" + environment.Id.String()
	owners := decodeResponse[[]api.EnvironmentGrant](t, []byte(web("GET", environmentPath+"/grants", "", 200)))
	if len(owners) != 1 || owners[0].PrincipalKind != api.EnvironmentGrantPrincipalKindServiceAccount ||
		owners[0].PrincipalId != account.Id || owners[0].Role != api.EnvironmentRoleOwner {
		t.Fatal("the service account did not receive the environment owner grant")
	}
	bearer(raw, "DELETE", environmentPath, "", 204)

	const groups = "/api/v1/groups"
	group := decodeResponse[api.Group](t, []byte(bearer(raw, "POST", groups, `{"name":"Release managers"}`, 201)))
	groupPath := groups + "/" + group.Id.String()
	web("PUT", groupPath+"/members", fmt.Sprintf(`{"user_ids":[%q]}`, session.UserId), 200)
	bearer(raw, "PUT", admins+"/group/"+group.Id.String(), "", 204)

	// Leave only the group path to administration for the signed-in user.
	human := admins + "/user/" + session.UserId.String()
	web("DELETE", human, "", 403)
	bearer(raw, "DELETE", human, "", 204)
	testGroupConflicts(t, web, group, session.UserId)
	if !strings.Contains(web("GET", admins, "", 200), group.Id.String()) {
		t.Fatal("group conflict removed the administrator grant")
	}
	bearer(raw, "DELETE", groupPath, "", 204)
	web("GET", admins, "", 403)
	web("PUT", human, "", 403)
	bearer(raw, "PUT", human, "", 204)
	administrators := decodeResponse[[]api.GlobalAdministrator](t, []byte(web("GET", admins, "", 200)))
	restored := false
	for _, item := range administrators {
		if item.PrincipalId == group.Id {
			t.Fatal("deleted group retained global grant")
		}
		if item.PrincipalKind == api.GlobalAdministratorPrincipalKindUser && item.PrincipalId == session.UserId &&
			item.PrincipalName != nil && *item.PrincipalName != "" {
			restored = true
		}
	}
	if !restored {
		t.Fatal("administrator list omitted the restored user and its display name")
	}
	bearer(raw, "DELETE", grant, "", 403)
	bearer(raw, "POST", accountPath+"/disable", "", 403)
	bearer(raw, "DELETE", accountPath, "", 403)
	// A rejected Authorization header must never fall back to the browser cookie.
	req := request("GET", accounts, "")
	req.Header.Set("Authorization", "Bearer invalid")
	send(browser, req, 401)
	req.Header.Add("Authorization", "Bearer "+raw)
	send(browser, req, 401)

	web("DELETE", grant, "", 204)
	bearer(raw, "GET", accounts, "", 403)
	web("PUT", grant, "", 204)
	web("POST", tokenPath+"/disable", "", 200)
	bearer(raw, "GET", admins, "", 401)
	web("POST", tokenPath+"/enable", "", 200)
	bearer(raw, "GET", admins, "", 200)
	web("POST", accountPath+"/disable", "", 200)
	bearer(raw, "GET", accounts, "", 401)
	web("POST", tokenPath+"/enable", "", 409)
	web("POST", accountPath+"/enable", "", 200)
	bearer(raw, "GET", accounts, "", 401)
	web("POST", tokenPath+"/enable", "", 200)
	bearer(raw, "GET", accounts, "", 200)
	web("DELETE", tokenPath, "", 204)
	bearer(raw, "GET", accounts, "", 401)
	web("DELETE", accountPath, "", 204)
	web("GET", accountPath, "", 404)
	if strings.Contains(web("GET", admins, "", 200), account.Id.String()) {
		t.Fatal("deleted service account retained global grant")
	}

	events := web("GET", "/api/v1/audit-events?action=service_account_token.create&status=succeeded", "", 200)
	var page api.AuditPage
	if json.Unmarshal([]byte(events), &page) != nil || len(page.Items) != 1 {
		t.Fatal("missing credential creation history")
	}
	event := page.Items[0]
	if event.ResourceId == nil || *event.ResourceId != account.Id.String() || event.Details["token_id"] != created.Id.String() ||
		event.ActorId == nil || *event.ActorId != session.UserId || strings.Contains(events, *created.ClientSecret) || strings.Contains(events, *created.Token) {
		t.Fatal("audit history lost the original identities or included credentials")
	}

	events = web("GET", "/api/v1/audit-events?actor_kind=service_account&actor="+account.Id.String()+"&status=succeeded&q="+group.Id.String(), "", 200)
	if strings.Contains(events, *created.ClientSecret) || strings.Contains(events, *created.Token) || strings.Contains(events, raw) {
		t.Fatal("group history contained a credential secret")
	}
	if json.Unmarshal([]byte(events), &page) != nil {
		t.Fatal("invalid group history")
	}
	want := map[string]string{
		"identity.group.create":       "group",
		"identity.global_admin.grant": "global_administrator",
		"identity.group.delete":       "group",
	}
	for _, event := range page.Items {
		if event.ResourceType != want[event.Action] || event.ResourceId == nil || *event.ResourceId != group.Id.String() ||
			event.Details["group_id"] != group.Id.String() || event.Details["group_name"] != group.Name ||
			event.ActorId == nil || *event.ActorId != account.Id || event.Details["actor_name"] != account.Name ||
			event.Details["credential_id"] != created.Id.String() {
			t.Fatalf("%s lost the group or acting credential reference", event.Action)
		}
		delete(want, event.Action)
	}
	if len(want) > 0 {
		t.Fatalf("missing audit events after deleting group and actor: %v", want)
	}
}

func testGroupConflicts(t *testing.T, web func(string, string, string, int) string, group api.Group, memberID uuid.UUID) {
	t.Helper()
	const groups = "/api/v1/groups"
	conflict := fmt.Sprintf(`{"name":%q}`, group.Name)
	duplicate := decodeResponse[api.Problem](t, []byte(web("POST", groups, conflict, 409)))
	if duplicate.Code != "group_exists" || !strings.Contains(duplicate.Detail, "A group with that name already exists") {
		t.Fatalf("unexpected duplicate group problem: %+v", duplicate)
	}
	otherName := "Integration auditors " + uuid.NewString()
	other := decodeResponse[api.Group](t, []byte(web("POST", groups, fmt.Sprintf(`{"name":%q}`, otherName), 201)))
	path := groups + "/" + other.Id.String()
	web("PATCH", path, conflict, 409)
	current := decodeResponse[api.Group](t, []byte(web("GET", groups+"/"+group.Id.String(), "", 200)))
	if current.Name != group.Name || !slices.Equal(current.MemberIds, []uuid.UUID{memberID}) {
		t.Fatalf("original group changed after conflict: %+v", current)
	}
	if renamed := decodeResponse[api.Group](t, []byte(web("GET", path, "", 200))); renamed.Name != otherName || len(renamed.MemberIds) != 0 {
		t.Fatalf("renamed group changed after conflict: %+v", renamed)
	}
	web("DELETE", path, "", 204)
}
