import type { AppConfig, FilterSubscription } from "./types";

export type ConfigDraftGuard = {
  loaded: boolean;
  force: boolean;
  dirty: boolean;
  savedAtStart: string;
  savedNow: string;
  draftAtStart: string | null;
  draftNow: string | null;
};

export function shouldPreserveConfigDraft(state: ConfigDraftGuard): boolean {
  return state.loaded && (
    (!state.force && state.dirty) ||
    state.savedNow !== state.savedAtStart ||
    state.draftNow !== state.draftAtStart
  );
}

/**
 * 将服务端最新下载结果里的只读统计/时间/错误元数据按 (id, url) 回填进草稿订阅列表，
 * 保留用户在草稿中对订阅名称、启用状态、排序和增删的编辑。
 */
export function mergeFilterMetadataFromAuthoritative(
  draftFilters: FilterSubscription[],
  latestFilters: FilterSubscription[],
): FilterSubscription[] {
  return draftFilters.map((draftItem) => {
    const matched = latestFilters.find(
      (latestItem) => latestItem.id === draftItem.id && latestItem.url === draftItem.url,
    );
    if (!matched) {
      return structuredClone(draftItem);
    }
    return {
      ...structuredClone(draftItem),
      rule_count: matched.rule_count,
      block_rule_count: matched.block_rule_count,
      allow_rule_count: matched.allow_rule_count,
      ignored_rule_count: matched.ignored_rule_count,
      ignored_comment_count: matched.ignored_comment_count,
      ignored_regex_count: matched.ignored_regex_count,
      ignored_unsupported_count: matched.ignored_unsupported_count,
      ignored_invalid_count: matched.ignored_invalid_count,
      last_updated: matched.last_updated,
      last_error: matched.last_error,
    };
  });
}

/**
 * 手动更新过滤清单成功后，以本次提交的配置快照为基准合并服务端最新权威配置：
 * - 未在更新期间继续编辑的字段（含最新订阅规则数、更新时间等元数据）直接采用权威结果；
 * - 更新期间用户新做的编辑（即使改回更早的旧基线值）按字段保留，避免丢失用户输入；
 * - 若更新期间也改动了订阅列表，则保留用户列表改动并按 (id, url) 回填服务端最新元数据。
 */
export function mergeConfigAfterManualFilterUpdate(
  submittedConfig: AppConfig,
  latestConfig: AppConfig,
  currentDraft: AppConfig | null,
): AppConfig {
  if (!currentDraft) {
    return structuredClone(latestConfig);
  }
  const next = structuredClone(latestConfig);
  const keys = Object.keys(latestConfig) as Array<keyof AppConfig>;
  for (const key of keys) {
    if (key === "filter_system_proxy_url") {
      continue;
    }
    if (key === "filters") {
      if (JSON.stringify(currentDraft.filters) !== JSON.stringify(submittedConfig.filters)) {
        next.filters = mergeFilterMetadataFromAuthoritative(
          currentDraft.filters,
          latestConfig.filters,
        );
      }
      continue;
    }
    if (JSON.stringify(currentDraft[key]) !== JSON.stringify(submittedConfig[key])) {
      (next as Record<string, unknown>)[key] = structuredClone(currentDraft[key]);
    }
  }
  return next;
}

/**
 * 手动清单更新的提交结果未知（如断连、超时或提交前报错）时的保守合并：
 * - 凡是用户在事务前或事务期间修改过、且服务端当前权威配置尚未体现该值的字段，全部保留为用户草稿，绝不静默丢弃；
 * - 服务端已体现用户提交值或用户从未修改的字段同步为服务端最新权威值；
 * - 订阅列表在保留用户编辑（启用/名称/排序/增删）的同时按 (id, url) 回填最新服务端统计元数据。
 */
export function mergeConfigAfterUnknownManualFilterUpdate(params: {
  savedBeforeOp: AppConfig | null;
  submittedConfig: AppConfig;
  latestConfig: AppConfig;
  currentDraft: AppConfig | null;
}): AppConfig {
  const { savedBeforeOp, submittedConfig, latestConfig, currentDraft } = params;
  if (!currentDraft) {
    return structuredClone(latestConfig);
  }
  const next = structuredClone(latestConfig);
  const keys = Object.keys(latestConfig) as Array<keyof AppConfig>;
  for (const key of keys) {
    if (key === "filter_system_proxy_url") {
      continue;
    }
    const editedDuringOp =
      JSON.stringify(currentDraft[key]) !== JSON.stringify(submittedConfig[key]);
    const editedBeforeOp =
      savedBeforeOp !== null &&
      JSON.stringify(submittedConfig[key]) !== JSON.stringify(savedBeforeOp[key]);

    if (key === "filters") {
      if (editedDuringOp) {
        next.filters = mergeFilterMetadataFromAuthoritative(
          currentDraft.filters,
          latestConfig.filters,
        );
      } else if (editedBeforeOp) {
        const merged = mergeFilterMetadataFromAuthoritative(
          currentDraft.filters,
          latestConfig.filters,
        );
        // 若按元数据回填后与服务端列表已完全一致，说明服务端已提交该列表编辑；否则保留用户编辑并附加最新元数据。
        next.filters =
          JSON.stringify(merged) === JSON.stringify(latestConfig.filters)
            ? structuredClone(latestConfig.filters)
            : merged;
      }
      continue;
    }

    if (editedDuringOp) {
      (next as Record<string, unknown>)[key] = structuredClone(currentDraft[key]);
    } else if (
      editedBeforeOp &&
      JSON.stringify(latestConfig[key]) !== JSON.stringify(submittedConfig[key])
    ) {
      (next as Record<string, unknown>)[key] = structuredClone(currentDraft[key]);
    }
  }
  return next;
}

/** 只有服务端明确确认提交，才允许把本次提交的字段当作草稿基线。 */
export function mergeFilterUpdateDraft(params: {
  committed: boolean;
  savedBeforeOp: AppConfig | null;
  submittedConfig: AppConfig;
  latestConfig: AppConfig;
  currentDraft: AppConfig | null;
}): AppConfig {
  return params.committed
    ? mergeConfigAfterManualFilterUpdate(params.submittedConfig, params.latestConfig, params.currentDraft)
    : mergeConfigAfterUnknownManualFilterUpdate(params);
}

/**
 * 按事务前基线与事务前草稿，将服务端权威字段合并到当前草稿：
 * - 事务开始后用户新编辑的字段始终保留；
 * - 事务前已编辑但服务端未改动的字段保持草稿；
 * - 服务端确已修改的关键运行字段（enabled / listen_port）在未被用户在途改写时同步权威值；
 * - 可选同步其他未改动字段（用于重同步整份配置时保留其他无关草稿并合并权威变更）。
 */
export function mergeAuthoritativeFieldSyncDraft(params: {
  currentDraft: AppConfig | null;
  latestConfig: AppConfig;
  savedBeforeOp: AppConfig | null;
  draftBeforeOp: AppConfig | null;
  keys: Array<keyof AppConfig>;
  mergeUntouchedOtherFields?: boolean;
}): AppConfig {
  const {
    currentDraft,
    latestConfig,
    savedBeforeOp,
    draftBeforeOp,
    keys,
    mergeUntouchedOtherFields = false,
  } = params;
  if (!currentDraft) {
    return structuredClone(latestConfig);
  }
  const copy = structuredClone(currentDraft);
  const keySet = new Set<keyof AppConfig>(keys);

  for (const key of keys) {
    if (key === "filters") {
      const userEditedDuringOp =
        draftBeforeOp !== null &&
        JSON.stringify(currentDraft.filters) !== JSON.stringify(draftBeforeOp.filters);
      const userEditedBeforeOp =
        savedBeforeOp !== null &&
        JSON.stringify(currentDraft.filters) !== JSON.stringify(savedBeforeOp.filters);
      if (!userEditedDuringOp && !userEditedBeforeOp) {
        copy.filters = structuredClone(latestConfig.filters);
      } else {
        copy.filters = mergeFilterMetadataFromAuthoritative(
          currentDraft.filters,
          latestConfig.filters,
        );
      }
      continue;
    }

    const userEditedDuringOp =
      draftBeforeOp !== null &&
      JSON.stringify(currentDraft[key]) !== JSON.stringify(draftBeforeOp[key]);
    if (userEditedDuringOp) {
      continue;
    }
    const userEditedBeforeOp =
      savedBeforeOp !== null &&
      JSON.stringify(currentDraft[key]) !== JSON.stringify(savedBeforeOp[key]);
    const serverChangedField =
      savedBeforeOp === null ||
      JSON.stringify(latestConfig[key]) !== JSON.stringify(savedBeforeOp[key]);
    if (
      !userEditedBeforeOp ||
      ((key === "enabled" || key === "listen_port") && serverChangedField)
    ) {
      (copy as Record<string, unknown>)[key] = structuredClone(latestConfig[key]);
    }
  }

  if (mergeUntouchedOtherFields) {
    const allKeys = Object.keys(latestConfig) as Array<keyof AppConfig>;
    for (const key of allKeys) {
      if (keySet.has(key)) continue;
      const userEditedDuringOp =
        draftBeforeOp !== null &&
        JSON.stringify(currentDraft[key]) !== JSON.stringify(draftBeforeOp[key]);
      const userEditedBeforeOp =
        savedBeforeOp !== null &&
        JSON.stringify(currentDraft[key]) !== JSON.stringify(savedBeforeOp[key]);
      if (!userEditedDuringOp && !userEditedBeforeOp) {
        (copy as Record<string, unknown>)[key] = structuredClone(latestConfig[key]);
      } else if (key === "filters") {
        copy.filters = mergeFilterMetadataFromAuthoritative(
          currentDraft.filters,
          latestConfig.filters,
        );
      }
    }
  }

  return copy;
}

export function configSaveCompletion(
  submittedFingerprint: string,
  currentFingerprint: string,
): { savedFingerprint: string; dirty: boolean } {
  return {
    savedFingerprint: submittedFingerprint,
    dirty: currentFingerprint !== submittedFingerprint,
  };
}

export function rebaseConfigFingerprint(
  fingerprint: string,
  authoritativeFields: Record<string, unknown>,
): string {
  if (!fingerprint) {
    return fingerprint;
  }
  const parsed: unknown = JSON.parse(fingerprint);
  if (!isRecord(parsed)) {
    throw new Error("配置指纹格式无效");
  }
  for (const [key, value] of Object.entries(authoritativeFields)) {
    if (Object.prototype.hasOwnProperty.call(parsed, key)) {
      parsed[key] = value;
    }
  }
  return JSON.stringify(parsed);
}

export type QueryLogRuleDraft = {
  blacklist: string;
  dnsRewrites: string;
};

export function mergeQueryLogRuleIntoDraft(
  draft: QueryLogRuleDraft,
  authoritative: QueryLogRuleDraft,
  action: "block" | "allow" | "rewrite",
): QueryLogRuleDraft {
  const intendedLine = lastConfigLine(
    action === "rewrite" ? authoritative.dnsRewrites : authoritative.blacklist,
  );
  const domain = action === "rewrite"
    ? intendedLine.split(/\s+/)[0]
    : intendedLine.replace(/^@@/, "").replace(/^\|\|/, "").replace(/\^$/, "");
  if (!domain) {
    throw new Error("服务端未返回可合并的查询日志规则");
  }

  const next: QueryLogRuleDraft = {
    blacklist: removeExactDomainRules(draft.blacklist, domain),
    dnsRewrites: removeExactDnsRewrites(draft.dnsRewrites, domain),
  };
  if (action === "rewrite") {
    next.dnsRewrites = appendConfigLine(next.dnsRewrites, intendedLine);
  } else {
    next.blacklist = appendConfigLine(next.blacklist, intendedLine);
  }
  return next;
}

function lastConfigLine(value: string): string {
  const lines = value.split(/\r?\n/);
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    const line = lines[index].trim();
    if (line) {
      return line;
    }
  }
  return "";
}

function removeExactDomainRules(value: string, domain: string): string {
  const block = `||${domain}^`.toLocaleLowerCase();
  const allow = `@@||${domain}^`.toLocaleLowerCase();
  return value
    .split(/\r?\n/)
    .filter((line) => {
      const normalized = line.trim().toLocaleLowerCase();
      return normalized !== block && normalized !== allow;
    })
    .join("\n");
}

function removeExactDnsRewrites(value: string, domain: string): string {
  const normalizedDomain = domain.toLocaleLowerCase();
  return value
    .split(/\r?\n/)
    .filter((line) => (line.trim().split(/\s+/)[0] ?? "").toLocaleLowerCase() !== normalizedDomain)
    .join("\n");
}

function appendConfigLine(value: string, line: string): string {
  return value && !value.endsWith("\n") ? `${value}\n${line}` : `${value}${line}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
