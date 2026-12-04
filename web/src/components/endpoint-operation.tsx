"use client";

import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { httpStatusTone } from "@/lib/status";
import type { Asset } from "@/lib/types";
import { cn } from "@/lib/utils";

// Endpoint operations (server/operation_index.go): on /graphql, JSON-RPC, SOAP
// and parameter dispatchers an endpoint asset is one operation, keyed
// "<kind>:<name>" ("graphql:mutation AddFolder", "jsonrpc:user.get").

const KIND_LABEL: Record<string, string> = {
  graphql: "GraphQL",
  jsonrpc: "JSON-RPC",
  soap: "SOAP",
  param: "dispatch",
};

const KIND_COLOR: Record<string, string> = {
  graphql: "bg-pink-500/15 text-pink-600 dark:text-pink-400",
  jsonrpc: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  soap: "bg-orange-500/15 text-orange-600 dark:text-orange-400",
  param: "bg-violet-500/15 text-violet-600 dark:text-violet-400",
};

/** The URL cell of an endpoint: the URL, and under it the operation when it has one. */
export function EndpointURLCell({ asset }: { asset: Asset }) {
  const op = asset.operation ?? "";
  const cut = op.indexOf(":");
  const kind = cut > 0 ? op.slice(0, cut) : "";
  const name = cut > 0 ? op.slice(cut + 1) : op;
  const isWrite = /^(mutation|subscription)\b/.test(name);
  return (
    <div className="min-w-0">
      <div className="truncate font-mono text-xs" title={asset.url}>
        {asset.url || "—"}
      </div>
      {op && (
        <div className="mt-1 flex min-w-0 items-center gap-1.5" title={op}>
          <span
            className={cn(
              "shrink-0 rounded px-1.5 py-0.5 font-semibold text-[10px] leading-none",
              KIND_COLOR[kind] ?? "bg-muted text-muted-foreground",
            )}
          >
            {KIND_LABEL[kind] ?? kind}
          </span>
          <span className={cn("truncate font-mono text-xs", isWrite && "font-semibold")}>{name}</span>
        </div>
      )}
    </div>
  );
}

/** Param chips of an endpoint: name, its declared type when known, and where it goes. */
export function endpointParamLabels(asset: Asset): string[] {
  return (asset.params ?? []).map((p) => {
    const item = p as Record<string, string>;
    if (!item.name) return "?";
    const typ = item.type ? `: ${item.type}` : "";
    return `${item.name}${typ} (${item.location || item.in || "?"})`;
  });
}

type SeenRecord = { status?: number; n?: number; ok?: number };

/**
 * Who called the operation and what they got, summed over the tasks and the
 * program recording (extra.seen[owner][actor]).
 */
export function SeenAsCell({ asset }: { asset: Asset }) {
  const seen = (asset.extra?.seen ?? {}) as Record<string, Record<string, SeenRecord>>;
  const byActor = new Map<string, { status: number; n: number; ok: number; owners: string[] }>();
  for (const [owner, actors] of Object.entries(seen)) {
    for (const [actor, r] of Object.entries(actors ?? {})) {
      const cur = byActor.get(actor) ?? { status: 0, n: 0, ok: 0, owners: [] };
      cur.n += r.n ?? 0;
      cur.ok += r.ok ?? 0;
      cur.status = r.status ?? cur.status;
      cur.owners.push(owner);
      byActor.set(actor, cur);
    }
  }
  if (byActor.size === 0) {
    return <span className="text-muted-foreground text-xs">{asset.operation ? t("Not called yet") : "—"}</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {[...byActor.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([actor, r]) => (
          <Tooltip key={actor}>
            <TooltipTrigger asChild>
              <Badge variant="outline" className="gap-1 font-mono text-[10px]">
                <span>{actor}</span>
                <span className={httpStatusTone(r.ok > 0 ? 200 : r.status)}>{r.ok > 0 ? "2xx" : r.status || "?"}</span>
                <span className="text-muted-foreground">×{r.n}</span>
              </Badge>
            </TooltipTrigger>
            <TooltipContent>
              {t("{ok} of {n} requests answered 2xx; last status {status}. From: {owners}", {
                ok: r.ok,
                n: r.n,
                status: r.status,
                owners: r.owners.join(", "),
              })}
            </TooltipContent>
          </Tooltip>
        ))}
    </div>
  );
}
