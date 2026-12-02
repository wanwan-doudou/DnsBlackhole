export type RewriteEntry = {
  id: string;
  domain: string;
  target: string;
  comment: string;
};

/**
 * 解析 DNS 重写多行文本为结构化条目。
 * 注释行与空行保留在高级文本视图；每条有效行格式为 `域名 目标值 [# 备注]`。
 */
export function parseDnsRewrites(raw: string): RewriteEntry[] {
  const entries: RewriteEntry[] = [];
  const lines = raw.split(/\r?\n/);
  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      return;
    }
    const [body, ...commentParts] = trimmed.split("#");
    const tokens = body.trim().split(/\s+/).filter(Boolean);
    if (tokens.length < 2) {
      return;
    }
    entries.push({
      id: `rw-${index}-${tokens[0]}-${tokens[1]}`,
      domain: tokens[0],
      target: tokens.slice(1).join(" "),
      comment: commentParts.join("#").trim(),
    });
  });
  return entries;
}

export function serializeDnsRewrites(entries: readonly RewriteEntry[]): string {
  return entries
    .map((entry) => {
      const base = `${entry.domain.trim()} ${entry.target.trim()}`;
      return entry.comment.trim() ? `${base} # ${entry.comment.trim()}` : base;
    })
    .join("\n");
}

export function appendDnsRewrite(raw: string, domain: string, target: string, comment = ""): string {
  const cleanDomain = domain.trim();
  const cleanTarget = target.trim();
  if (!cleanDomain || !cleanTarget) {
    return raw;
  }
  const line = comment.trim()
    ? `${cleanDomain} ${cleanTarget} # ${comment.trim()}`
    : `${cleanDomain} ${cleanTarget}`;
  const trimmed = raw.trimEnd();
  return trimmed ? `${trimmed}\n${line}` : line;
}

export function removeDnsRewriteAt(raw: string, targetIndex: number): string {
  const lines = raw.split(/\r?\n/);
  let entryCursor = 0;
  const kept: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      kept.push(line);
      continue;
    }
    const [body] = trimmed.split("#");
    const tokens = body.trim().split(/\s+/).filter(Boolean);
    if (tokens.length < 2) {
      kept.push(line);
      continue;
    }
    if (entryCursor !== targetIndex) {
      kept.push(line);
    }
    entryCursor += 1;
  }
  return kept.join("\n").trim();
}
