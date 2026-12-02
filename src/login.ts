import { t } from "./i18n";

export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_BYTES = 128;

export function passwordIssue(password: string, confirm: string): string | null {
  if ([...password].length < MIN_PASSWORD_LENGTH) {
    return t("管理密码至少需要 {p0} 个字符", { p0: MIN_PASSWORD_LENGTH });
  }
  if (new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES) {
    return t("管理密码不能超过 {p0} 字节", { p0: MAX_PASSWORD_BYTES });
  }
  if (/[\u0000-\u001f\u007f-\u009f]/u.test(password)) {
    return t("管理密码不能包含控制字符");
  }
  if (password !== confirm) {
    return t("两次输入的密码不一致");
  }
  return null;
}
