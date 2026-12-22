"use client";

import * as React from "react";

import { ChevronDownIcon, MailIcon, PlusIcon, SettingsIcon, TrashIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { TaskCredential } from "@/lib/types";

// Email bases are operator-set and live only in the browser (never in the repo,
// since BOUNTEX is public): the alias base (wearehackerone) and the fallback.
const BASE_KEY = "bountex.email.base";
const FALLBACK_KEY = "bountex.email.fallback";

function readStored(key: string): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem(key) ?? "";
}

type EmailVariant = { label: string; value: string; role: string; desc: string };

// emailVariants builds the role picks from the configured alias base plus the
// fallback. The +alias encodes the role, so one base covers attacker and victim.
function emailVariants(base: string, fallback: string): EmailVariant[] {
  const out: EmailVariant[] = [];
  const push = (label: string, value: string, role: string, desc: string) => {
    if (value.includes("@") && !out.some((o) => o.value === value)) out.push({ label, value, role, desc });
  };
  if (base.includes("@")) {
    const [local, domain] = base.split("@");
    const root = local.split("+")[0];
    push(t("alias (no role)"), `${root}@${domain}`, "", t("first account / sites that reject +alias"));
    push(t("+attacker"), `${root}+attacker@${domain}`, "attacker", t("the account that attacks / escalates"));
    push(t("+victim"), `${root}+victim@${domain}`, "victim", t("the target account whose data you try to reach"));
  }
  if (fallback.includes("@")) {
    push(t("fallback (real)"), fallback, "attacker", t("when the site rejects the alias domain or only allows SSO"));
  }
  return out;
}

// Credentials tab (#3): the task's test accounts — user-declared (program alias
// accounts) and agent-recorded (accounts the workers registered themselves).
// Passwords are masked server-side and never sent to the browser.
export function CredentialsTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<TaskCredential[] | null>(null);
  const [error, setError] = React.useState("");
  const [domain, setDomain] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [note, setNote] = React.useState("");
  const [adding, setAdding] = React.useState(false);
  // Email-base config (browser-local): the alias base + the fallback email.
  const [base, setBase] = React.useState("");
  const [fallback, setFallback] = React.useState("");
  const [configOpen, setConfigOpen] = React.useState(false);

  React.useEffect(() => {
    setBase(readStored(BASE_KEY));
    setFallback(readStored(FALLBACK_KEY));
  }, []);

  function saveEmailConfig() {
    window.localStorage.setItem(BASE_KEY, base.trim());
    window.localStorage.setItem(FALLBACK_KEY, fallback.trim());
    setBase(base.trim());
    setFallback(fallback.trim());
    setConfigOpen(false);
  }

  // Picking a role fills the email; for a role alias it also seeds the note.
  function pickVariant(v: EmailVariant) {
    setUsername(v.value);
    if (v.role && !note.trim()) setNote(v.role);
  }

  const variants = emailVariants(base, fallback);

  const load = React.useCallback(() => {
    api
      .taskCredentials(taskId)
      .then((r) => {
        setItems(r);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Agent runs can record credentials mid-task; a light poll keeps the tab current.
    const stopPolling = setVisibleInterval(load, 15000);
    return stopPolling;
  }, [load]);

  async function add() {
    if (!domain.trim() || !username.trim()) return;
    setAdding(true);
    try {
      await api.addTaskCredential(taskId, {
        domain: domain.trim(),
        username: username.trim(),
        password, // empty = "agent generates and records it"
        note: note.trim(),
      });
      setDomain("");
      setUsername("");
      setPassword("");
      setNote("");
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAdding(false);
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteTaskCredential(taskId, id);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Test accounts")}</CardTitle>
        <CardDescription>
          {t(
            "Test accounts for this task. Entries with an empty password mean the agent registers that account and records it. Agent-recorded accounts appear here automatically.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {items === null ? (
          <Skeleton className="h-24 w-full" />
        ) : items.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No test accounts")}</EmptyTitle>
              <EmptyDescription>
                {t(
                  "Add one below, or declare them when creating the task — the agent reuses them for authenticated testing.",
                )}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex flex-col divide-y">
            {items.map((c) => (
              <div key={c.id} className="flex flex-wrap items-center gap-2 py-2.5">
                <code className="text-sm font-medium">{c.domain}</code>
                <span className="text-muted-foreground text-sm">{c.username}</span>
                <Badge variant={c.source === "agent" ? "secondary" : "outline"}>
                  {c.source === "agent" ? t("agent-recorded") : t("declared")}
                </Badge>
                <div className="ml-auto flex items-center gap-1">
                  <code className="max-w-40 truncate rounded bg-muted px-2 py-0.5 text-sm">
                    {c.password === "" ? t("— agent generates —") : t("stored, hidden")}
                  </code>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7"
                    aria-label={t("Delete credential")}
                    onClick={() => remove(c.id)}
                  >
                    <TrashIcon />
                  </Button>
                </div>
                {c.note ? <p className="text-muted-foreground w-full text-xs">{c.note}</p> : null}
              </div>
            ))}
          </div>
        )}
        <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
          <Input
            placeholder={t("domain (e.g. target.example.com)")}
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
          <div className="flex gap-1">
            <Input
              placeholder={t("email or username")}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="icon" aria-label={t("Pick email by role")} title={t("Pick email by role")}>
                  <MailIcon />
                  <ChevronDownIcon className="size-3" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-72">
                <DropdownMenuLabel>{t("Email by role")}</DropdownMenuLabel>
                {variants.length === 0 ? (
                  <div className="text-muted-foreground px-2 py-1.5 text-xs">
                    {t("Configure your email bases first.")}
                  </div>
                ) : (
                  variants.map((v) => (
                    <DropdownMenuItem key={v.value} onClick={() => pickVariant(v)} className="flex-col items-start gap-0">
                      <span className="font-medium">{v.label}</span>
                      <span className="text-muted-foreground font-mono text-xs">{v.value}</span>
                      <span className="text-muted-foreground text-xs">{v.desc}</span>
                    </DropdownMenuItem>
                  ))
                )}
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => setConfigOpen(true)}>
                  <SettingsIcon /> {t("Configure emails…")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
          <Input
            placeholder={t("password (empty = agent generates)")}
            type="text"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <Button variant="outline" disabled={adding || !domain.trim() || !username.trim()} onClick={add}>
            <PlusIcon /> {t("Add")}
          </Button>
          <Input
            className="sm:col-span-4"
            placeholder={t("note (optional, e.g. program alias account)")}
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
      </CardContent>

      <Dialog open={configOpen} onOpenChange={setConfigOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Email bases")}</DialogTitle>
            <DialogDescription>
              {t(
                "Stored in this browser only, never in the repo. The role picker builds +attacker / +victim from the alias base; the fallback is used when a site rejects the alias domain or only allows SSO.",
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="email-base">{t("Alias base")}</Label>
              <Input
                id="email-base"
                placeholder="you+role@wearehackerone.com"
                value={base}
                onChange={(e) => setBase(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="email-fallback">{t("Fallback email")}</Label>
              <Input
                id="email-fallback"
                placeholder="you@example.com"
                value={fallback}
                onChange={(e) => setFallback(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfigOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button onClick={saveEmailConfig}>{t("Save")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
