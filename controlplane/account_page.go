package main

import (
	"bytes"
	_ "embed"
	"net/http"
)

//go:embed account.html
var accountTemplate []byte

//go:embed desktop_downloads.js
var desktopDownloadsScript []byte

//go:embed account_assets/account.css
var accountStylesheet []byte

//go:embed account_assets/web-lockup.svg
var accountLockup []byte

//go:embed account_assets/instrument-sans-latin.woff2
var accountFont []byte

// Keep account styles, branding, and the shared desktop chooser in the document.
var accountPage = buildAccountPage()

func buildAccountPage() []byte {
	page := bytes.Replace(accountTemplate, []byte("/* embedded-account-style */"), accountStylesheet, 1)
	page = bytes.Replace(page, []byte("<!-- embedded-account-lockup -->"), accountLockup, 1)
	return bytes.Replace(page, []byte("/* embedded-desktop-downloads */"), desktopDownloadsScript, 1)
}

// accountPagePaths are the user-center URLs. The page routes on the client side,
// reading ?token= on verify/reset and ?plan= on checkout (linked from the marketing site).
var accountPagePaths = []string{
	"/account", "/account/{$}", "/account/login", "/account/register", "/account/verify",
	"/account/reset", "/account/forgot", "/account/checkout",
}

func (a *api) accountPageRoutes() {
	for _, path := range accountPagePaths {
		a.mux.HandleFunc("GET "+path, serveAccountPage)
	}
	a.mux.HandleFunc("GET /account/assets/instrument-sans-latin.woff2", serveAccountFont)
	a.mux.HandleFunc("GET /v1/account/session", a.marketingSession)
}

func serveAccountFont(w http.ResponseWriter, _ *http.Request) {
	sendResponse(w, response{status: 200, body: accountFont, contentType: "font/woff2"})
}

// serveAccountPage sends the page with no-referrer: verify and reset URLs carry a
// one-time token, which must not leak through the Referer of any request or link.
func serveAccountPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; "+
		"style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://downloads.aifree.sg; frame-ancestors 'none'")
	sendResponse(w, response{status: 200, body: accountPage, contentType: "text/html; charset=utf-8"})
}
