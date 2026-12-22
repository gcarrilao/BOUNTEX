"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArrowLeftIcon,
  PlusIcon,
  RefreshCwIcon,
  RocketIcon,
  SaveIcon,
  TagsIcon,
  TrashIcon,
  TriangleAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { parseCompanyScopeText } from "@/lib/company-scope";
import type { Company, ProgramDetail, ProgramIdentity, ProgramRules } from "@/lib/types";
import { cn } from "@/lib/utils";

// Programs: a company (bug bounty program or pentest engagement) is what tasks
// are launched from. Everything set here (scope in and out, rules, headers,
// test accounts and their recorded sessions) is inherited by its tasks, and
// later changes are pushed to the live ones (server/programs.go).

const errMsg = (e: unknown) => (e as Error).message;

// span renders a duration in seconds as a compact "45s" / "12m" / "3h" / "2d".
function span(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

// splitEntries accepts one entry per line, or several separated by commas.
function splitEntries(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

// Label → badge colour. login is the thing worth doing; account means it is
// already done; cloudflare is a hard gate. Anything else renders as outline.
const LABEL_VARIANT: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  login: "default",
  account: "secondary",
  cloudflare: "destructive",
};

// H1 quality labels render as outline with a tinted border/text so they read as
// a distinct group from the structural login/account/cloudflare badges.
const QUALITY_CLASS: Record<string, string> = {
  fresh: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
  "fast-pay": "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
  managed: "border-sky-500/50 text-sky-600 dark:text-sky-400",
  "low-barrier": "border-sky-500/50 text-sky-600 dark:text-sky-400",
  "safe-harbor": "border-violet-500/50 text-violet-600 dark:text-violet-400",
  untouched: "border-amber-500/50 text-amber-600 dark:text-amber-400",
};

function LabelBadges({ labels }: { labels?: string[] }) {
  if (!labels || labels.length === 0) return null;
  return (
    <span className="ml-2 inline-flex flex-wrap gap-1 align-middle">
      {labels.map((l) => (
        <Badge
          key={l}
          variant={LABEL_VARIANT[l] ?? "outline"}
          className={`px-1.5 py-0 font-normal text-[10px] ${QUALITY_CLASS[l] ?? ""}`}
        >
          {l}
        </Badge>
      ))}
    </span>
  );
}

// ManualLabelEditor lets the operator add/remove hand-set labels on a program.
// Auto labels (login/account/cloudflare) are managed by the derive and are not
// shown here — only manual_labels are removable.
function ManualLabelEditor({ company, onChanged }: { company: Company; onChanged: () => void }) {
  const [value, setValue] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const manual = company.manual_labels ?? [];

  const add = () => {
    const label = value.trim();
    if (!label || busy) return;
    setBusy(true);
    api
      .addCompanyLabel(company.id, label)
      .then(() => {
        setValue("");
        onChanged();
      })
      .catch((e) => toast.error(errMsg(e)))
      .finally(() => setBusy(false));
  };
  const remove = (label: string) => {
    setBusy(true);
    api
      .deleteCompanyLabel(company.id, label)
      .then(onChanged)
      .catch((e) => toast.error(errMsg(e)))
      .finally(() => setBusy(false));
  };

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className="ml-1 size-6 align-middle text-muted-foreground"
          aria-label={t("Edit labels")}
        >
          <TagsIcon className="size-3.5" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-64">
        <div className="flex flex-col gap-2">
          <p className="font-medium text-sm">{t("Manual labels")}</p>
          {manual.length > 0 ? (
            <div className="flex flex-wrap gap-1">
              {manual.map((l) => (
                <Badge key={l} variant="outline" className="gap-1 px-1.5 py-0 font-normal text-[11px]">
                  {l}
                  <button
                    type="button"
                    className="hover:text-destructive"
                    onClick={() => remove(l)}
                    aria-label={t("Remove label")}
                  >
                    <XIcon className="size-3" />
                  </button>
                </Badge>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-xs">{t("None yet. Auto labels can't be removed here.")}</p>
          )}
          <div className="flex gap-1">
            <Input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  add();
                }
              }}
              placeholder={t("new label")}
              className="h-8"
            />
            <Button size="sm" onClick={add} disabled={busy || !value.trim()}>
              {t("Add")}
            </Button>
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}

const PROGRAM_FILTERS = [
  { key: "worth", label: "Worth a login" },
  { key: "fresh", label: "Fresh" },
  { key: "fast-pay", label: "Fast pay" },
  { key: "managed", label: "Managed triage" },
  { key: "low-barrier", label: "Low barrier" },
  { key: "safe-harbor", label: "Safe harbor" },
  { key: "untouched", label: "Untouched" },
  { key: "login", label: "Has login" },
  { key: "account", label: "Has account" },
  { key: "cloudflare", label: "Cloudflare" },
  { key: "all", label: "All" },
] as const;
type ProgramFilter = (typeof PROGRAM_FILTERS)[number]["key"];

const hasLabel = (c: Company, l: string) => (c.labels ?? []).includes(l);

// "Worth a login" = has a login surface, no account yet, and not hard-gated.
// Every other filter but "all" just keeps programs carrying that label.
function matchesFilter(c: Company, f: ProgramFilter): boolean {
  if (f === "all") return true;
  if (f === "worth") {
    return hasLabel(c, "login") && !hasLabel(c, "account") && !hasLabel(c, "cloudflare");
  }
  return hasLabel(c, f);
}

// Priority score: how worth hunting a program is, given the H1 quality signals.
// Weighted for the goal "report and get a response" — managed triage (consistent
// response) and low barrier (can report without rep) count most. Tweak here.
const PRIORITY_WEIGHTS: Record<string, number> = {
  managed: 3,
  "low-barrier": 2,
  fresh: 2,
  untouched: 1,
  "fast-pay": 1,
  "safe-harbor": 1,
};

function priorityScore(c: Company): number {
  return (c.labels ?? []).reduce((s, l) => s + (PRIORITY_WEIGHTS[l] ?? 0), 0);
}

function ProgramList() {
  const [items, setItems] = React.useState<Company[] | null>(null);
  const [error, setError] = React.useState("");
  const [filter, setFilter] = React.useState<ProgramFilter>("worth");
  const [deriving, setDeriving] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .companies()
      .then((r) => {
        setItems(r);
        setError("");
      })
      .catch((e) => setError(errMsg(e)));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  const derive = React.useCallback(() => {
    setDeriving(true);
    api
      .deriveCompanyLabels()
      .then((r) => {
        toast.success(t("Labelled {n} program(s)", { n: r.companies }));
        load();
      })
      .catch((e) => toast.error(errMsg(e)))
      .finally(() => setDeriving(false));
  }, [load]);

  const shown = React.useMemo(
    () =>
      (items ?? [])
        .filter((c) => matchesFilter(c, filter))
        .sort((a, b) => priorityScore(b) - priorityScore(a) || a.name.localeCompare(b.name)),
    [items, filter],
  );

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Programs")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "A program is a bug bounty program or pentest engagement. Its scope, rules and test accounts are inherited by every task launched from it.",
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={derive} disabled={deriving}>
            <TagsIcon className="size-4" /> {t("Re-derive labels")}
          </Button>
          <Button variant="outline" size="sm" onClick={load}>
            <RefreshCwIcon className="size-4" /> {t("Refresh")}
          </Button>
        </div>
      </div>

      {items && items.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5">
          {PROGRAM_FILTERS.map((f) => {
            const n = items.filter((c) => matchesFilter(c, f.key)).length;
            return (
              <Button
                key={f.key}
                variant={filter === f.key ? "default" : "outline"}
                size="sm"
                onClick={() => setFilter(f.key)}
              >
                {t(f.label)} <span className="ml-1 tabular-nums opacity-70">{n}</span>
              </Button>
            );
          })}
        </div>
      ) : null}

      {error ? <p className="text-destructive text-sm">{error}</p> : null}
      {items === null && !error ? <Skeleton className="h-32 w-full" /> : null}
      {items?.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>{t("No programs")}</EmptyTitle>
            <EmptyDescription>{t("Create a company on the Assets page to start a program.")}</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : null}
      {items && items.length > 0 ? (
        <Card className="py-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Program")}</TableHead>
                <TableHead className="w-32 text-right">{t("Scope entries")}</TableHead>
                <TableHead className="w-32 text-right">{t("Assets")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((c) => (
                <TableRow key={c.id}>
                  <TableCell>
                    {priorityScore(c) > 0 ? (
                      <span
                        className="mr-2 inline-flex w-5 justify-center rounded bg-muted px-1 font-mono text-[11px] text-muted-foreground tabular-nums align-middle"
                        title="Priority score"
                      >
                        {priorityScore(c)}
                      </span>
                    ) : null}
                    <Link href={`/function/programs?id=${c.id}`} className="font-medium hover:underline">
                      {c.name}
                    </Link>
                    <LabelBadges labels={c.labels} />
                    <ManualLabelEditor company={c} onChanged={load} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{c.scope?.length ?? 0}</TableCell>
                  <TableCell className="text-right tabular-nums">{c.asset_count ?? 0}</TableCell>
                </TableRow>
              ))}
              {shown.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={3} className="text-center text-muted-foreground text-sm">
                    {t("No programs match this filter.")}
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </Card>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Detail
// ---------------------------------------------------------------------------

function ProgramView({ id }: { id: number }) {
  const [program, setProgram] = React.useState<ProgramDetail | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(() => {
    api
      .program(id)
      .then((r) => {
        setProgram(r);
        setError("");
      })
      .catch((e) => setError(errMsg(e)));
  }, [id]);

  React.useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-2">
        <Button asChild variant="ghost" size="icon" className="size-7">
          <Link href="/function/programs" aria-label={t("Back to programs")}>
            <ArrowLeftIcon />
          </Link>
        </Button>
        <h1 className="min-w-0 flex-1 truncate font-semibold text-xl tracking-tight">
          {program?.company.name ?? t("Program")}
        </h1>
        <Button variant="outline" size="sm" onClick={load}>
          <RefreshCwIcon className="size-4" /> {t("Refresh")}
        </Button>
      </div>
      {error ? <p className="text-destructive text-sm">{error}</p> : null}
      {program === null && !error ? <Skeleton className="h-64 w-full" /> : null}
      {program ? (
        <>
          <NewTaskCard programId={id} />
          <div className="grid gap-4 xl:grid-cols-2">
            <InScopeCard programId={id} program={program} onChanged={load} />
            <OutOfScopeCard programId={id} program={program} onChanged={load} />
          </div>
          <RulesCard key={`rules-${id}`} programId={id} rules={program.rules} onSaved={load} />
          <AccountsCard programId={id} program={program} onChanged={load} />
          <TasksCard program={program} />
        </>
      ) : null}
    </div>
  );
}

// The server rejects shorter goals: a prompt must name the target and what
// counts as success to carry a testable objective.
const MIN_GOAL_CHARS = 80;

// NewTaskCard launches a task from the program: it inherits scope, rules,
// headers, accounts and sessions, so only the prompt is needed.
function NewTaskCard({ programId }: { programId: number }) {
  const router = useRouter();
  const [name, setName] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [postExploitation, setPostExploitation] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [launchError, setLaunchError] = React.useState("");
  const goalLength = goal.trim().length;
  const goalOk = goalLength >= MIN_GOAL_CHARS;

  async function launch() {
    if (!goalOk) return;
    setBusy(true);
    setLaunchError("");
    try {
      const task = await api.launchProgramTask(programId, {
        name: name.trim(),
        goal: goal.trim(),
        post_exploitation: postExploitation,
      });
      toast.success(t("Task launched"));
      router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
    } catch (e) {
      // Surface the server's reason (e.g. a goal it finds too vague) verbatim.
      setLaunchError(errMsg(e));
      setBusy(false);
    }
  }

  return (
    <Card className="border-primary/40">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <RocketIcon className="size-4" /> {t("New task")}
        </CardTitle>
        <CardDescription>
          {t("The task inherits this program's scope, rules, headers, test accounts and recorded sessions.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Input placeholder={t("Task name (optional)")} value={name} onChange={(e) => setName(e.target.value)} />
        <Textarea
          className="min-h-24"
          placeholder={t("Goal: what the agents should test (the task prompt)")}
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
        />
        <p
          className={cn(
            "text-xs tabular-nums",
            goalOk ? "text-muted-foreground" : "text-amber-600 dark:text-amber-400",
          )}
        >
          {t("{count}/{min} characters: name the target and what counts as success", {
            count: goalLength,
            min: MIN_GOAL_CHARS,
          })}
        </p>
        {launchError ? <p className="text-destructive text-sm">{launchError}</p> : null}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <Checkbox
              id="program-post-exploitation"
              checked={postExploitation}
              onCheckedChange={(v) => setPostExploitation(v === true)}
            />
            <Label htmlFor="program-post-exploitation">{t("Post-exploitation")}</Label>
          </div>
          <Button className="ml-auto" disabled={busy || !goalOk} onClick={launch}>
            <RocketIcon /> {busy ? t("Launching…") : t("Launch task")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function InScopeCard({
  programId,
  program,
  onChanged,
}: {
  programId: number;
  program: ProgramDetail;
  onChanged: () => void;
}) {
  const [text, setText] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [issues, setIssues] = React.useState<string[]>([]);

  async function add() {
    const parsed = parseCompanyScopeText(text);
    const lineErrors = parsed.errors.map((e) => t("Line {line}: {error}", { line: e.line, error: e.error }));
    if (parsed.rules.length === 0) {
      setIssues(lineErrors);
      return;
    }
    setBusy(true);
    try {
      const r = await api.addCompanyScope(programId, parsed.rules);
      setIssues([...lineErrors, ...(r.errors ?? []), ...(r.warnings ?? [])]);
      toast.success(t("{count} scope entries added", { count: r.added }));
      setText("");
      onChanged();
    } catch (e) {
      setIssues([...lineErrors, errMsg(e)]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("In scope")}</CardTitle>
        <CardDescription>{t("Domains, IPs and CIDRs the program's tasks may test.")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {program.scope.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No scope entries yet.")}</p>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {program.scope.map((s) => (
              <Badge key={s.id} variant="outline" className="font-mono" title={s.kind}>
                {s.raw || s.domain || s.net || s.value}
              </Badge>
            ))}
          </div>
        )}
        <Textarea
          className="min-h-20 font-mono text-sm"
          placeholder={t("One entry per line, e.g. *.example.com")}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <IssueList title={t("Some entries were not added")} items={issues} />
        <Button variant="outline" className="self-end" disabled={busy || !text.trim()} onClick={add}>
          <PlusIcon /> {t("Add to scope")}
        </Button>
      </CardContent>
    </Card>
  );
}

function OutOfScopeCard({
  programId,
  program,
  onChanged,
}: {
  programId: number;
  program: ProgramDetail;
  onChanged: () => void;
}) {
  const [text, setText] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [notHost, setNotHost] = React.useState<string[]>([]);

  async function add() {
    const entries = splitEntries(text);
    if (entries.length === 0) return;
    setBusy(true);
    try {
      const r = await api.addProgramExclusions(programId, entries, reason.trim());
      setNotHost(r.not_a_host);
      toast.success(t("{count} exclusions added", { count: r.added }));
      setText("");
      onChanged();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(eid: number) {
    try {
      await api.deleteProgramExclusion(programId, eid);
      onChanged();
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Out of scope")}</CardTitle>
        <CardDescription>{t("Hosts the egress blocks for every task of this program.")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {program.exclusions.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No exclusions.")}</p>
        ) : (
          <div className="flex flex-col divide-y">
            {program.exclusions.map((x) => (
              <div key={x.id} className="flex items-center gap-2 py-1.5">
                <code className="text-sm">{x.raw || x.domain}</code>
                {x.reason ? <span className="truncate text-muted-foreground text-xs">{x.reason}</span> : null}
                <Button
                  size="icon"
                  variant="ghost"
                  className="ml-auto size-7"
                  aria-label={t("Delete exclusion")}
                  onClick={() => remove(x.id)}
                >
                  <TrashIcon />
                </Button>
              </div>
            ))}
          </div>
        )}
        <Textarea
          className="min-h-20 font-mono text-sm"
          placeholder={t("One host per line (or comma separated)")}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <div className="flex gap-2">
          <Input placeholder={t("Reason (optional)")} value={reason} onChange={(e) => setReason(e.target.value)} />
          <Button variant="outline" disabled={busy || !text.trim()} onClick={add}>
            <PlusIcon /> {t("Add")}
          </Button>
        </div>
        <IssueList title={t("Not a host, so the egress cannot enforce it")} items={notHost} />
      </CardContent>
    </Card>
  );
}

function IssueList({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <Alert>
      <TriangleAlertIcon />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        <ul className="list-disc pl-4">
          {items.map((x) => (
            <li key={x} className="break-all">
              {x}
            </li>
          ))}
        </ul>
      </AlertDescription>
    </Alert>
  );
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

type HeaderRow = { key: number; name: string; value: string };

function RulesCard({ programId, rules, onSaved }: { programId: number; rules: ProgramRules; onSaved: () => void }) {
  const nextKey = React.useRef(0);
  const toRows = React.useCallback(
    (h: Record<string, string>) => Object.entries(h).map(([name, value]) => ({ key: nextKey.current++, name, value })),
    [],
  );
  const [oos, setOos] = React.useState<string[]>(rules.oos_vulns);
  const [programRules, setProgramRules] = React.useState<string[]>(rules.rules);
  const [headers, setHeaders] = React.useState<HeaderRow[]>(() => toRows(rules.headers));
  const [notes, setNotes] = React.useState(rules.notes);
  const [busy, setBusy] = React.useState(false);

  async function save() {
    setBusy(true);
    try {
      const h: Record<string, string> = {};
      for (const row of headers) {
        if (row.name.trim()) h[row.name.trim()] = row.value;
      }
      const saved = await api.setProgramRules(programId, {
        oos_vulns: oos.map((s) => s.trim()).filter(Boolean),
        rules: programRules.map((s) => s.trim()).filter(Boolean),
        headers: h,
        notes,
      });
      setOos(saved.oos_vulns ?? []);
      setProgramRules(saved.rules ?? []);
      setHeaders(toRows(saved.headers ?? {}));
      setNotes(saved.notes ?? "");
      toast.success(t("Rules saved and pushed to the program's live tasks"));
      onSaved();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Rules")}</CardTitle>
        <CardDescription>
          {t("Saved rules become constraints of every task of this program, including the ones already running.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <div className="grid gap-5 xl:grid-cols-2">
          <ListEditor
            label={t("Out-of-scope vulnerability classes")}
            placeholder={t("e.g. Self-XSS")}
            items={oos}
            onChange={setOos}
          />
          <ListEditor
            label={t("Program rules")}
            placeholder={t("e.g. No more than 5 requests per second")}
            items={programRules}
            onChange={setProgramRules}
          />
        </div>
        <div className="flex flex-col gap-2">
          <Label>{t("Required headers")}</Label>
          {headers.map((row) => (
            <div key={row.key} className="flex gap-2">
              <Input
                className="font-mono text-sm"
                placeholder={t("Header name")}
                value={row.name}
                onChange={(e) =>
                  setHeaders((hs) => hs.map((x) => (x.key === row.key ? { ...x, name: e.target.value } : x)))
                }
              />
              <Input
                className="font-mono text-sm"
                placeholder={t("Value")}
                value={row.value}
                onChange={(e) =>
                  setHeaders((hs) => hs.map((x) => (x.key === row.key ? { ...x, value: e.target.value } : x)))
                }
              />
              <Button
                size="icon"
                variant="ghost"
                aria-label={t("Remove")}
                onClick={() => setHeaders((hs) => hs.filter((x) => x.key !== row.key))}
              >
                <TrashIcon />
              </Button>
            </div>
          ))}
          <Button
            variant="outline"
            size="sm"
            className="self-start"
            onClick={() => setHeaders((hs) => [...hs, { key: nextKey.current++, name: "", value: "" }])}
          >
            <PlusIcon /> {t("Add header")}
          </Button>
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor="program-notes">{t("Notes")}</Label>
          <Textarea
            id="program-notes"
            className="min-h-24"
            placeholder={t("Context the agents should know about this program")}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>
        <Button className="self-end" disabled={busy} onClick={save}>
          <SaveIcon /> {t("Save rules")}
        </Button>
      </CardContent>
    </Card>
  );
}

function ListEditor({
  label,
  placeholder,
  items,
  onChange,
}: {
  label: string;
  placeholder: string;
  items: string[];
  onChange: (items: string[]) => void;
}) {
  const [draft, setDraft] = React.useState("");

  function add() {
    const v = draft.trim();
    if (!v) return;
    onChange([...items, v]);
    setDraft("");
  }

  return (
    <div className="flex flex-col gap-2">
      <Label>{label}</Label>
      {items.map((item, i) => (
        // Items are free text and may repeat while being edited; position is the identity.
        // biome-ignore lint/suspicious/noArrayIndexKey: rows have no stable id
        <div key={i} className="flex gap-2">
          <Input value={item} onChange={(e) => onChange(items.map((x, j) => (j === i ? e.target.value : x)))} />
          <Button
            size="icon"
            variant="ghost"
            aria-label={t("Remove")}
            onClick={() => onChange(items.filter((_, j) => j !== i))}
          >
            <TrashIcon />
          </Button>
        </div>
      ))}
      <div className="flex gap-2">
        <Input
          placeholder={placeholder}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              add();
            }
          }}
        />
        <Button variant="outline" size="icon" aria-label={t("Add")} disabled={!draft.trim()} onClick={add}>
          <PlusIcon />
        </Button>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Test accounts
// ---------------------------------------------------------------------------

const EXPIRY_WARN_SECONDS = 15 * 60;

function SessionState({ identity }: { identity?: ProgramIdentity }) {
  if (!identity) return <span className="text-muted-foreground text-xs">{t("no session")}</span>;
  const now = Date.now();
  const updated = Date.parse(identity.updated_at);
  const expires = identity.expires_at ? Date.parse(identity.expires_at) : Number.NaN;
  const left = (expires - now) / 1000;
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <Badge variant="secondary">{identity.auth}</Badge>
      {Number.isFinite(updated) ? (
        <span className="text-muted-foreground text-xs">
          {t("updated {time} ago", { time: span((now - updated) / 1000) })}
        </span>
      ) : null}
      {Number.isFinite(left) && left <= EXPIRY_WARN_SECONDS ? (
        <span
          className={cn(
            "inline-flex items-center gap-1 font-medium text-xs",
            left <= 0 ? "text-destructive" : "text-amber-600 dark:text-amber-400",
          )}
        >
          <TriangleAlertIcon className="size-3" />
          {left <= 0 ? t("expired {time} ago", { time: span(-left) }) : t("expires in {time}", { time: span(left) })}
        </span>
      ) : null}
    </div>
  );
}

function AccountsCard({
  programId,
  program,
  onChanged,
}: {
  programId: number;
  program: ProgramDetail;
  onChanged: () => void;
}) {
  const [domain, setDomain] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [note, setNote] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function add() {
    if (!domain.trim() || !username.trim()) return;
    setBusy(true);
    try {
      await api.addProgramCredential(programId, {
        domain: domain.trim(),
        username: username.trim(),
        password,
        note: note.trim(),
      });
      setDomain("");
      setUsername("");
      setPassword("");
      setNote("");
      onChanged();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(cid: number) {
    try {
      await api.deleteProgramCredential(programId, cid);
      onChanged();
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Test accounts")}</CardTitle>
        <CardDescription>
          {t(
            "Accounts the program's tasks test with. Sessions are recorded with the BOUNTEX Capture browser extension: log in as the account with recording on and its session shows up here.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {program.accounts.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No test accounts")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Username")}</TableHead>
                <TableHead>{t("Role")}</TableHead>
                <TableHead>{t("Domain")}</TableHead>
                <TableHead>{t("Session")}</TableHead>
                <TableHead className="w-10" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {program.accounts.map((a) => (
                <TableRow key={a.id}>
                  <TableCell className="font-medium">{a.username}</TableCell>
                  <TableCell className="text-muted-foreground">{a.note || "—"}</TableCell>
                  <TableCell>
                    <code className="text-xs">{a.domain}</code>
                  </TableCell>
                  <TableCell>
                    <SessionState identity={a.identity} />
                  </TableCell>
                  <TableCell>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-7"
                      aria-label={t("Delete credential")}
                      onClick={() => remove(a.id)}
                    >
                      <TrashIcon />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_1fr_auto]">
          <Input
            placeholder={t("domain (e.g. target.example.com)")}
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
          <Input placeholder={t("email or username")} value={username} onChange={(e) => setUsername(e.target.value)} />
          <Input
            placeholder={t("password (empty = agent generates)")}
            type="text"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <Input placeholder={t("role (e.g. admin, member)")} value={note} onChange={(e) => setNote(e.target.value)} />
          <Button variant="outline" disabled={busy || !domain.trim() || !username.trim()} onClick={add}>
            <PlusIcon /> {t("Add")}
          </Button>
        </div>
        {program.other_identities.length > 0 ? (
          <div className="flex flex-col gap-2">
            <Label>{t("Other recorded sessions")}</Label>
            <div className="flex flex-col divide-y">
              {program.other_identities.map((idn) => (
                <div key={`${idn.name}@${idn.host}`} className="flex flex-wrap items-center gap-2 py-1.5">
                  <span className="font-medium text-sm">{idn.name}</span>
                  <code className="text-muted-foreground text-xs">{idn.host}</code>
                  <div className="ml-auto">
                    <SessionState identity={idn} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------

function TasksCard({ program }: { program: ProgramDetail }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Tasks")}</CardTitle>
        <CardDescription>{t("Tasks launched from this program.")}</CardDescription>
      </CardHeader>
      <CardContent>
        {program.tasks.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No tasks yet.")}</p>
        ) : (
          <div className="flex flex-col divide-y">
            {program.tasks.map((task) => (
              <div key={task.id} className="flex items-center gap-2 py-2">
                <Link
                  href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                  className="min-w-0 flex-1 truncate font-medium text-sm hover:underline"
                >
                  {task.name || `#${task.id}`}
                </Link>
                <StatusBadge domain="task" value={task.status} dot />
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------

function ProgramsInner() {
  const params = useSearchParams();
  const id = Number(params.get("id") ?? "");
  if (Number.isInteger(id) && id > 0) return <ProgramView key={id} id={id} />;
  return <ProgramList />;
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ProgramsPage() {
  return (
    <React.Suspense fallback={null}>
      <ProgramsInner />
    </React.Suspense>
  );
}
