import { describe, expect, it } from "vitest";
import { validControllerUrl } from "./config";
import { isSensitiveKey, redactHeader, redactSdp, redactSetCookie, redactText, redactUrl } from "./redact";
import { hostMatches, inScope, originPattern } from "./scope";
import { ALLOWED_PAGE_KINDS, categoryOf } from "./types";

describe("redaction", () => {
  it("matches sensitive key names by word, not substring", () => {
    for (const k of ["password", "authToken", "access_token", "X-API-Key", "client_secret", "sessionId", "ice-ufrag"])
      expect(isSensitiveKey(k), k).toBe(true);
    for (const k of ["authorized_by", "theme", "author", "passage", "pinned_tab", "tokenizer_mode"])
      expect(isSensitiveKey(k), k).toBe(false);
  });

  it("redacts set-cookie values but keeps names and attributes", () => {
    expect(redactSetCookie("sid=abc123; Path=/; HttpOnly")).toBe("sid=[REDACTED:len=6]; Path=/; HttpOnly");
    expect(redactHeader("Set-Cookie", "a=1; Secure\nb=22")).toBe("a=[REDACTED:len=1]; Secure\nb=[REDACTED:len=2]");
    expect(redactHeader("cookie", "a=1; b=xyz")).toBe("a=[REDACTED:len=1]; b=[REDACTED:len=3]");
    expect(redactHeader("Authorization", "Bearer abcdefghijkl")).toBe("[REDACTED:len=19]");
    expect(redactHeader("content-type", "text/html")).toBe("text/html");
  });

  it("redacts URL credentials, sensitive query values and fragments", () => {
    const out = redactUrl("https://user:pw@app.example.test/cb?code=1&access_token=abc&page=2#frag");
    expect(out).toBe("https://app.example.test/cb?code=1&access_token=[REDACTED]&page=2");
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl";
    expect(redactUrl(`https://a.test/?x=${jwt}`)).toBe("https://a.test/?x=[REDACTED]");
    expect(redactText(`token ${jwt} and Bearer abcdefghijklmnop`)).toBe("token [REDACTED:jwt] and Bearer [REDACTED]");
  });

  it("redacts ICE credentials and crypto lines in SDP", () => {
    const sdp = "v=0\r\na=ice-ufrag:abcd\r\na=ice-pwd:secretsecretsecret\r\na=crypto:1 AES_CM_128 inline:xyz\r\na=candidate:1 1 udp 1 192.0.2.1 5000 typ host";
    const out = redactSdp(sdp);
    expect(out).not.toContain("secretsecret");
    expect(out).not.toContain("abcd\n");
    expect(out).toContain("a=ice-ufrag:[REDACTED:len=4]");
    expect(out).toContain("a=candidate:1 1 udp 1 192.0.2.1 5000 typ host");
  });
});

describe("scope", () => {
  const scope = [{ authorization_id: "a", host_patterns: ["app.example.test", "*.cdn.example.test"], environment: "production", valid_until: null }];
  it("matches exact hosts and sub-domain wildcards like the controller", () => {
    expect(hostMatches("*.example.test", "a.example.test")).toBe(true);
    expect(hostMatches("*.example.test", "example.test")).toBe(false);
    expect(hostMatches("*.example.test", "evilexample.test")).toBe(false);
    expect(hostMatches("app.example.test", "APP.example.test.")).toBe(true);
  });
  it("only accepts http(s) pages covered by an unexpired authorization", () => {
    expect(inScope(scope, "https://app.example.test/x")).toBe(true);
    expect(inScope(scope, "https://img.cdn.example.test/")).toBe(true);
    expect(inScope(scope, "https://other.test/")).toBe(false);
    expect(inScope(scope, "chrome://settings")).toBe(false);
    expect(inScope([{ ...scope[0], valid_until: "2000-01-01T00:00:00Z" }], "https://app.example.test/")).toBe(false);
  });
  it("builds a single-origin match pattern", () => {
    expect(originPattern("https://app.example.test:8443/a?b")).toBe("https://app.example.test/*");
  });
});

describe("config & kinds", () => {
  it("only allows loopback controllers", () => {
    expect(validControllerUrl("http://127.0.0.1:8765/x")).toBe("http://127.0.0.1:8765");
    expect(validControllerUrl("http://localhost:8765")).toBe("http://localhost:8765");
    expect(validControllerUrl("https://controller.example.com")).toBeNull();
    expect(validControllerUrl("file:///etc/passwd")).toBeNull();
  });
  it("page events can't claim to be webRequest events", () => {
    expect(ALLOWED_PAGE_KINDS.has("http.response")).toBe(false);
    expect(categoryOf("rtc.stats")).toBe("webrtc");
    expect(categoryOf("nav.committed")).toBe("http");
    expect(categoryOf("page.storage")).toBe("page");
  });
});
