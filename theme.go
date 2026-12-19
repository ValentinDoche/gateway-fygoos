package gateway

import (
	"encoding/json"
	"sort"
)

// ThemeScript makes the "(prefers-color-scheme: dark)" media query follow the
// FygoOS theme when the app runs in a FygoOS window, so an app in "auto" or
// "system" theme mode switches with FygoOS, live. FygoOS sets
// theme-mode="dark" on its <body>; the gateway makes the window same-origin,
// so the script can read and watch it. Outside FygoOS (external port) it does
// nothing.
//
// storage sets localStorage keys that are not set yet, for apps that keep the
// theme mode there (qui: {"theme": "system"}).
func ThemeScript(storage map[string]string) string {
	keys := make([]string, 0, len(storage))
	for k := range storage {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	defaults := ""
	for _, k := range keys {
		kj, _ := json.Marshal(k)
		vj, _ := json.Marshal(storage[k])
		defaults += "  try { if (localStorage.getItem(" + string(kj) + ") === null) localStorage.setItem(" + string(kj) + ", " + string(vj) + "); } catch (e) {}\n"
	}
	return themeHead + defaults + "})();\n"
}

const themeHead = `(function () {
  var body;
  try { if (window.parent !== window) body = window.parent.document.body; } catch (e) {}
  if (!body) return;
  var QUERY = "(prefers-color-scheme: dark)";
  var listeners = [];
  var mql = {
    media: QUERY,
    onchange: null,
    get matches() { return body.getAttribute("theme-mode") === "dark"; },
    addEventListener: function (t, f) { if (t === "change") listeners.push(f); },
    removeEventListener: function (t, f) { listeners = listeners.filter(function (g) { return g !== f; }); },
    addListener: function (f) { listeners.push(f); },
    removeListener: function (f) { listeners = listeners.filter(function (g) { return g !== f; }); },
    dispatchEvent: function () { return true; }
  };
  var native = window.matchMedia.bind(window);
  window.matchMedia = function (q) {
    return q.replace(/\s+/g, " ").trim() === QUERY ? mql : native(q);
  };
  var last = mql.matches;
  new MutationObserver(function () {
    var now = mql.matches;
    if (now === last) return;
    last = now;
    var ev = { matches: now, media: QUERY };
    listeners.slice().forEach(function (f) { f(ev); });
    if (typeof mql.onchange === "function") mql.onchange(ev);
  }).observe(body, { attributes: true, attributeFilter: ["theme-mode"] });
`
