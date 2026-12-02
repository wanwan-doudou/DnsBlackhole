import { formatSparkDayLabel, formatSparkHourLabel } from "./format";
import type { HistoryPoint, TrafficBucket } from "./types";

export const DAILY_TREND_DAYS = 30;
export const HOURLY_TREND_MAX_HOURS = 48;

export function trendDayCountForHours(hours: number): number {
  if (hours === 0) {
    return DAILY_TREND_DAYS;
  }
  return Math.min(DAILY_TREND_DAYS, Math.max(2, Math.ceil(hours / 24) + 1));
}

export type TrafficField = "queries" | "blocked" | "bytes";

export function buildDailyTrafficSeries(
  buckets: TrafficBucket[] | undefined,
  field: TrafficField,
  dayCount = DAILY_TREND_DAYS,
  now = Date.now(),
): HistoryPoint[] {
  const pointCount = Math.max(1, Math.floor(dayCount));
  const today = new Date(now);
  today.setHours(0, 0, 0, 0);

  const dayStarts = Array.from({ length: pointCount }, (_, index) => {
    const date = new Date(today);
    date.setDate(today.getDate() - (pointCount - index - 1));
    return date.getTime();
  });
  const dayIndex = new Map(dayStarts.map((timestamp, index) => [timestamp, index]));
  const values = dayStarts.map((timestamp, index) => ({
    index,
    value: 0,
    label: formatSparkDayLabel(Math.floor(timestamp / 60000)),
  }));

  for (const bucket of buckets ?? []) {
    const date = new Date(bucket.minute * 60000);
    date.setHours(0, 0, 0, 0);
    const index = dayIndex.get(date.getTime());
    if (index !== undefined) {
      values[index].value += bucket[field] ?? 0;
    }
  }

  return values;
}

export function buildTrafficSeries(
  buckets: TrafficBucket[] | undefined,
  field: TrafficField,
  hours: number,
  now = Date.now(),
): HistoryPoint[] {
  if (hours > 0 && hours <= HOURLY_TREND_MAX_HOURS) {
    return buildHourlyTrafficSeries(buckets, field, hours, now);
  }
  return buildDailyTrafficSeries(buckets, field, trendDayCountForHours(hours), now);
}

export function buildHourlyTrafficSeries(
  buckets: TrafficBucket[] | undefined,
  field: TrafficField,
  hourCount: number,
  now = Date.now(),
): HistoryPoint[] {
  const pointCount = Math.max(1, Math.floor(hourCount));
  const currentHour = new Date(now);
  currentHour.setMinutes(0, 0, 0);
  const currentHourStart = currentHour.getTime();
  const hourStarts = Array.from(
    { length: pointCount },
    (_, index) => currentHourStart - (pointCount - index - 1) * 3_600_000,
  );
  const firstHourStart = hourStarts[0];
  const values = hourStarts.map((timestamp, index) => ({
    index,
    value: 0,
    label: formatSparkHourLabel(Math.floor(timestamp / 60_000)),
  }));

  for (const bucket of buckets ?? []) {
    const timestamp = bucket.minute * 60_000;
    const index = Math.floor((timestamp - firstHourStart) / 3_600_000);
    if (index >= 0 && index < values.length) {
      values[index].value += bucket[field] ?? 0;
    }
  }

  return values;
}
