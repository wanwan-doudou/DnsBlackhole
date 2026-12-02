import { getIntlLocale, t } from "./i18n";

type FormatterBundle = {
  count: Intl.NumberFormat;
  percent: Intl.NumberFormat;
  filterTime: Intl.DateTimeFormat;
  sparkDate: Intl.DateTimeFormat;
  sparkHour: Intl.DateTimeFormat;
  logTime: Intl.DateTimeFormat;
  logDate: Intl.DateTimeFormat;
};

const formatterCache = new Map<string, FormatterBundle>();

/** 按当前激活语言缓存 Intl 格式化器，兼顾零刷新切换语言与高频仪表盘渲染性能。 */
function formatters(): FormatterBundle {
  const locale = getIntlLocale();
  const cached = formatterCache.get(locale);
  if (cached) {
    return cached;
  }
  const bundle: FormatterBundle = {
    count: new Intl.NumberFormat(locale),
    percent: new Intl.NumberFormat(locale, { maximumFractionDigits: 2 }),
    filterTime: new Intl.DateTimeFormat(locale, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }),
    sparkDate: new Intl.DateTimeFormat(locale, { month: "2-digit", day: "2-digit" }),
    sparkHour: new Intl.DateTimeFormat(locale, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }),
    logTime: new Intl.DateTimeFormat(locale, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }),
    logDate: new Intl.DateTimeFormat(locale, {
      year: "numeric",
      month: "numeric",
      day: "numeric",
    }),
  };
  formatterCache.set(locale, bundle);
  return bundle;
}

export function formatCount(value: number): string {
  return formatters().count.format(value);
}

export function formatElapsedMs(value: number): string {
  const formatted = value < 1 ? value.toFixed(2) : Math.floor(value).toString();
  return t("{p0} 毫秒", { p0: formatted });
}

export function formatBytes(value: number | string): string {
  const numeric = typeof value === "string" ? Number(value) : value;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let size = Number.isFinite(numeric) ? Math.max(0, numeric) : 0;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  const digits = unit === 0 ? 0 : size >= 100 ? 0 : size >= 10 ? 1 : 2;
  return `${size.toFixed(digits)} ${units[unit]}`;
}

export function formatRate(blocked: number, queries: number): string {
  if (queries === 0) {
    return "0%";
  }
  return `${Math.round((blocked / queries) * 100)}%`;
}

export function formatPercent(value: number): string {
  return `${formatters().percent.format(value * 100)}%`;
}

export function formatDuration(hours: number): string {
  if (hours % (24 * 30) === 0) {
    return t("{p0} 个月", { p0: hours / (24 * 30) });
  }
  if (hours % 24 === 0) {
    return t("{p0} 天", { p0: hours / 24 });
  }
  return t("{p0} 小时", { p0: hours });
}

export function formatTime(value: number | null): string {
  if (!value) {
    return "-";
  }
  return formatters().filterTime.format(new Date(value * 1000));
}

export function formatLogTime(value: number): string {
  return formatters().logTime.format(new Date(value * 1000));
}

export function formatLogDate(value: number): string {
  return formatters().logDate.format(new Date(value * 1000));
}

export function formatRetentionScope(hours: number): string {
  if (hours <= 0) {
    return t("保留全部历史");
  }
  if (hours >= 48 && hours % 24 === 0) {
    return t("保留最近 {p0} 天", { p0: String(hours / 24) });
  }
  return t("保留最近 {p0} 小时", { p0: String(hours) });
}

export function retentionWindowIsShorter(queryLogHours: number, statisticsHours: number): boolean {
  if (queryLogHours <= 0) {
    return false;
  }
  return statisticsHours <= 0 || statisticsHours > queryLogHours;
}

export function formatSparkDayLabel(minute: number): string {
  return formatters().sparkDate.format(new Date(minute * 60000));
}

export function formatSparkHourLabel(minute: number): string {
  return formatters().sparkHour.format(new Date(minute * 60000));
}

export function formatPauseRemaining(deadline: number | null, nowSeconds = Math.floor(Date.now() / 1000)): string {
  if (!deadline) {
    return "";
  }
  const remaining = Math.max(0, deadline - nowSeconds);
  if (remaining >= 3600) {
    return t("剩余 {p0} 小时", { p0: Math.ceil(remaining / 3600) });
  }
  if (remaining >= 60) {
    return t("剩余 {p0} 分钟", { p0: Math.ceil(remaining / 60) });
  }
  return t("剩余 {p0} 秒", { p0: Math.max(1, remaining) });
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}
