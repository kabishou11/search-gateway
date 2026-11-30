/**
 * robots.txt parsing and matching, following the exclusion protocol as the major
 * crawlers implement it: rules are grouped by user agent, a rule's path is a prefix
 * that may contain `*` and end with `$`, and the longest matching rule wins, with
 * "allow" breaking ties.
 *
 * Matching is done by scanning for literal segments rather than by regular
 * expression, so a crafted file cannot turn a single lookup into heavy backtracking.
 */

interface CompiledRule {
  allow: boolean;
  /** The path pattern split on `*`. */
  segments: string[];
  /** True when the pattern ended with `$` and must match the whole path. */
  anchoredEnd: boolean;
  /** Pattern length as written; decides which of two matching rules is more specific. */
  length: number;
}

interface Group {
  agents: string[];
  rules: CompiledRule[];
  crawlDelaySeconds?: number;
}

export interface RobotsRules {
  rules: CompiledRule[];
  crawlDelaySeconds?: number;
  allows(url: URL): boolean;
}

function compileRule(value: string, allow: boolean): CompiledRule {
  const anchoredEnd = value.endsWith("$");
  return {
    allow,
    segments: (anchoredEnd ? value.slice(0, -1) : value).split("*"),
    anchoredEnd,
    length: value.length,
  };
}

function ruleMatches(rule: CompiledRule, path: string): boolean {
  let position = 0;
  for (const [index, segment] of rule.segments.entries()) {
    if (segment.length === 0) {
      continue;
    }
    if (index === 0) {
      if (!path.startsWith(segment)) {
        return false;
      }
      position = segment.length;
      continue;
    }
    const found = path.indexOf(segment, position);
    if (found < 0) {
      return false;
    }
    position = found + segment.length;
  }
  if (rule.anchoredEnd && rule.segments.at(-1) !== "") {
    return position === path.length;
  }
  return true;
}

/** Extracts the group that applies to `userAgent`, preferring the most specific agent name. */
export function parseRobots(text: string, userAgent: string): RobotsRules {
  const groups: Group[] = [];
  let current: Group | null = null;
  let previousWasAgent = false;

  for (const rawLine of text.split(/\r?\n/)) {
    const hash = rawLine.indexOf("#");
    const line = (hash >= 0 ? rawLine.slice(0, hash) : rawLine).trim();
    const colon = line.indexOf(":");
    if (colon < 0) {
      continue;
    }
    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (field === "user-agent") {
      if (!current || !previousWasAgent) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      previousWasAgent = true;
      continue;
    }
    previousWasAgent = false;
    if (!current) {
      continue; // rules that precede any user-agent line apply to nobody
    }
    if (field === "allow" || field === "disallow") {
      if (value.length > 0) {
        current.rules.push(compileRule(value, field === "allow"));
      }
    } else if (field === "crawl-delay") {
      const seconds = Number.parseFloat(value);
      if (Number.isFinite(seconds) && seconds >= 0) {
        current.crawlDelaySeconds = seconds;
      }
    }
  }

  const agent = userAgent.toLowerCase();
  let selected: Group | null = null;
  let specificity = -1;
  for (const group of groups) {
    const match = group.agents.find((name) => name === "*" || (name.length > 0 && agent.includes(name)));
    if (match === undefined) {
      continue;
    }
    const rank = match === "*" ? 0 : match.length;
    if (rank > specificity) {
      selected = group;
      specificity = rank;
    }
  }

  const rules = selected?.rules ?? [];
  const result: RobotsRules = {
    rules,
    allows(url: URL): boolean {
      const path = `${url.pathname}${url.search}`;
      let verdict = true;
      let bestLength = -1;
      for (const rule of rules) {
        if (!ruleMatches(rule, path)) {
          continue;
        }
        if (rule.length > bestLength) {
          verdict = rule.allow;
          bestLength = rule.length;
        } else if (rule.length === bestLength) {
          verdict = true;
        }
      }
      return verdict;
    },
  };
  if (selected?.crawlDelaySeconds !== undefined) {
    result.crawlDelaySeconds = selected.crawlDelaySeconds;
  }
  return result;
}
