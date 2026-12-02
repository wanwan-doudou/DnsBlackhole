import { describe, expect, it } from "vitest";
import { appendDnsRewrite, parseDnsRewrites, removeDnsRewriteAt, serializeDnsRewrites } from "./rewrites-model";

describe("rewrites-model", () => {
  it("parses entries and preserves inline comments while ignoring comment lines", () => {
    const raw = [
      "# 内网记录",
      "nas.home.arpa 192.168.1.10 # 家用 NAS",
      "*.dev.local 127.0.0.1",
      "",
    ].join("\n");

    const parsed = parseDnsRewrites(raw);
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toMatchObject({
      domain: "nas.home.arpa",
      target: "192.168.1.10",
      comment: "家用 NAS",
    });
    expect(parsed[1]).toMatchObject({
      domain: "*.dev.local",
      target: "127.0.0.1",
      comment: "",
    });
    expect(serializeDnsRewrites(parsed)).toBe(
      "nas.home.arpa 192.168.1.10 # 家用 NAS\n*.dev.local 127.0.0.1",
    );
  });

  it("appends and removes rewrites without dropping standalone comment lines", () => {
    const appended = appendDnsRewrite("# header", "router.lan", "192.168.1.1", "主路由");
    expect(appended).toBe("# header\nrouter.lan 192.168.1.1 # 主路由");
    expect(removeDnsRewriteAt(appended, 0)).toBe("# header");
  });
});
