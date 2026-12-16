package web

// 会话相关的用例。
//
// 这一组盯的是「登出到底有没有用」：以前令牌只有签名、服务端不记会话，
// 退出登录只清浏览器那一边，复制出去的令牌 30 天内照样能进后台。
// 现在令牌里带了会话 id，登出、改密码都会把它作废。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// loginForToken 走一次真实登录，返回服务端发的令牌。
func loginForToken(t *testing.T, s *Server, pass string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"`+pass+`"}`))
	req.RemoteAddr = "192.168.1.10:5000"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("登录应 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Token == "" {
		t.Fatalf("登录没返回令牌：%s", rec.Body.String())
	}
	return body.Token
}

func sessionReq(token string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.RemoteAddr = "192.168.1.10:5000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// TestLogoutRevokesToken 登出后同一个令牌必须立刻失效。
func TestLogoutRevokesToken(t *testing.T) {
	s := newTestServer("Pass-123456")
	tok := loginForToken(t, s, "Pass-123456")
	if !s.hasValidSession(sessionReq(tok)) {
		t.Fatal("刚登录的令牌应有效")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	req.RemoteAddr = "192.168.1.10:5000"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("登出应 200，实际 %d", rec.Code)
	}
	if s.hasValidSession(sessionReq(tok)) {
		t.Fatal("登出后旧令牌必须失效")
	}
	if c := rec.Header().Get("Set-Cookie"); !strings.Contains(c, "Max-Age=0") {
		t.Errorf("登出应清掉 Cookie，实际 %q", c)
	}
}

// TestLogoutOnlyRevokesItsOwnSession 登出只作废自己这一条，别把别的浏览器踢下线。
func TestLogoutOnlyRevokesItsOwnSession(t *testing.T) {
	s := newTestServer("Pass-123456")
	a := loginForToken(t, s, "Pass-123456")
	b := loginForToken(t, s, "Pass-123456")

	req := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	req.Header.Set("Authorization", "Bearer "+a)
	s.Handler().ServeHTTP(httptest.NewRecorder(), req)

	if s.hasValidSession(sessionReq(a)) {
		t.Fatal("登出的那条会话应失效")
	}
	if !s.hasValidSession(sessionReq(b)) {
		t.Fatal("另一条会话不该被牵连")
	}
}

// TestSessionsDoNotSurviveRestart 会话表只在内存里，重启后旧令牌不能用。
// 这是把令牌改成可吊销的代价，写在这里免得以后被当成 bug 改回去。
func TestSessionsDoNotSurviveRestart(t *testing.T) {
	old := newTestServer("Pass-123456")
	tok := old.signToken()
	if !old.validToken(tok) {
		t.Fatal("同一个进程里令牌应有效")
	}
	restarted := newTestServer("Pass-123456")
	if restarted.validToken(tok) {
		t.Fatal("重启后旧令牌应失效（会话表是空的）")
	}
}

// TestOldTokenFormatRejected 升级前发的两段式令牌一律不认，让用户重新登一次。
func TestOldTokenFormatRejected(t *testing.T) {
	s := newTestServer("Pass-123456")
	exp := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	legacy := exp + "." + s.tokenSig(exp)
	if s.validToken(legacy) {
		t.Fatal("旧格式令牌不能放行")
	}
}

// TestTokenIDInSignature 会话 id 必须进签名范围，改一个字符就不能用。
func TestTokenIDInSignature(t *testing.T) {
	s := newTestServer("Pass-123456")
	exp, id, sig, ok := parseToken(s.signToken())
	if !ok {
		t.Fatal("令牌格式不对")
	}
	other := exp + "." + strings.Repeat("0", len(id)) + "." + sig
	if s.validToken(other) {
		t.Fatal("id 改了签名没跟着变，不能放行")
	}
}

// TestExpiredTokenRejected 过期时间到了就不认，即使签名对、会话还在表里。
func TestExpiredTokenRejected(t *testing.T) {
	s := newTestServer("Pass-123456")
	id := "abc123"
	s.rememberSession(id, time.Now().Add(time.Hour))
	exp := strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)
	if s.validToken(exp + "." + id + "." + s.tokenSig(exp+"."+id)) {
		t.Fatal("过期令牌不能放行")
	}
}
