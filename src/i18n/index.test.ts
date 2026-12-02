import { describe, expect, it } from "vitest";
import { getLocale, setLocalePreference, subscribeLocale, t } from "./index";

describe("zero-reload i18n", () => {
  it("notifies subscribers and updates locale without reloading the page", () => {
    let notified = 0;
    const unsubscribe = subscribeLocale(() => {
      notified += 1;
    });
    try {
      setLocalePreference("en-US");
      expect(getLocale()).toBe("en-US");
      expect(notified).toBeGreaterThanOrEqual(1);

      setLocalePreference("zh-CN");
      expect(getLocale()).toBe("zh-CN");
      expect(t("概览")).toBe("概览");
    } finally {
      unsubscribe();
      setLocalePreference("zh-CN");
    }
  });
});
