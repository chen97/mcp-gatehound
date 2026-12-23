// The four screens of the MCP Gatehound window (SPEC §5.3).
//
// The GUI holds no state of record: everything here is read from `gatehound-core` through IPC
// commands, and re-read whenever the core pushes an event. Nothing is cached that the core
// could contradict.

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Status = "listening" | "paused" | "degraded";
type Dot = "ok" | "paused" | "bad" | "degraded";
type Resolution = "allow_once" | "allow_always" | "reject" | "reject_always";
type Decision = "allow" | "deny" | "ask";

interface Snapshot {
  status: Status;
  colour: Dot;
  running: boolean;
  listen_addr: string;
  auth: string;
  pending: number;
  tools: ToolInfo[];
  upstreams: Downstream[];
}

interface Downstream {
  name: string;
  kind: string;
  target: string;
  healthy: boolean;
}

interface ToolInfo {
  name: string;
  description: string;
  action: string;
  upstream: string | null;
  /// The script this tool runs, for a script action. Null for every other kind.
  script: string | null;
  /// The command line this tool spawns, caller values shown as <name>. Null for a proxy,
  /// which calls an upstream rather than running anything here.
  command: string | null;
  rate_limit: { per_hour: number; min_spacing_secs: number } | null;
  idempotent: boolean;
  /// The JSON Schema a caller sees, which is what the Debug tab fills its arguments from.
  schema: JsonSchema;
  /// Fired from the Debug tab, a read-only tool runs at once; anything else waits in Approvals.
  read_only: boolean;
}

interface JsonSchema {
  type?: string;
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
}

interface Applied {
  upstreams: string[];
  scripts: string[];
  tools: string[];
  identities: string[];
  replaced: string[];
}

type Severity = "note" | "warn" | "danger";

interface Finding {
  severity: Severity;
  rule: string;
  line: number;
  excerpt: string;
  why: string;
}

/// What the static read of a script found, before it is trusted.
interface ScriptReview {
  name: string;
  interpreter: string;
  sha256: string;
  bytes: number;
  lines: number;
  sandboxed: boolean;
  findings: Finding[];
}

interface ScriptView {
  name: string;
  interpreter: string;
  description: string;
  origin: string;
  local: boolean;
  sha256: string;
  body: string;
  sandboxed: boolean;
  findings: Finding[];
  used_by: string[];
  problem: string | null;
}

interface InterpreterView {
  id: string;
  sandboxed: boolean;
  extension: string;
}

interface MissingFile {
  tool: string;
  kind: "command" | { argument: number } | "working_directory";
  declared: string;
}

interface PackPlan {
  name: string;
  description: string;
  version: string;
  adds: Applied | null;
  collision: string | null;
  /// Why it would be refused for any other reason. Replace does not help with these.
  refusal: string | null;
  replaces: Applied | null;
  missing_env: string[];
  missing_files: MissingFile[];
  purposes: string[];
  scripts: ScriptReview[];
  dangerous: string[];
}

interface ApplyResult {
  applied: Applied;
  config_path: string;
  missing_env: string[];
}

interface TokenInfo {
  id: string;
  name: string;
  identity: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

interface Access {
  super_token: string;
  owner: string;
  endpoint: string;
  tokens: TokenInfo[];
}

interface Issued {
  secret: string;
  identity: string;
  allowed: string[];
  replaced: string[];
}

type Reach = "loopback" | "tailnet" | "internet";

// Mirrors `PublishState`, which serialises internally tagged: the discriminant is `state`.
type PublishState =
  | { state: "not_published" }
  | { state: "published"; via: string; reach: Reach; url: string | null; confirmed: boolean }
  | { state: "failed"; via: string; error: string };

type SecondFactor =
  | { kind: "access"; team_domain: string }
  | { kind: "reach"; reach: Reach }
  | { kind: "none" };

interface PublishForm {
  via: string;
  hostname: string;
  funnel: boolean;
  has_token: boolean;
  token_env: string;
  access_team_domain: string;
  access_aud: string;
}

interface PublishInfo {
  configured: string;
  state: PublishState;
  second_factor: SecondFactor;
  form: PublishForm;
}

interface Saved {
  config_path: string;
  warnings: string[];
  form: PublishForm;
}

interface Pending {
  id: string;
  ts: string;
  identity: string;
  tool: string;
  args_preview: string | null;
  /// `debug` when the operator fired this from the Debug tab. Null for a client's call.
  origin: string | null;
}

interface RequestLog {
  id: number;
  ts: string;
  identity: string | null;
  client_name: string | null;
  method: string | null;
  tool: string | null;
  args_json: string | null;
  decision: string | null;
  action_type: string | null;
  upstream: string | null;
  status: string | null;
  error: string | null;
  duration_ms: number | null;
  response_json: string | null;
  /// Which issued token got in. Null for the configured bearer, and for anything the operator
  /// did in this window.
  token_id: string | null;
  /// For an idempotent tool: whether this call acted, or replayed an earlier result. Null when
  /// the tool is not idempotent and the question does not arise.
  replayed: boolean | null;
  /// `debug` when the operator fired this from the Debug tab. Null for a client's call — which
  /// is every call that arrived over the wire.
  origin: string | null;
  /// The logged request this one was fired again from.
  replay_of: number | null;
}

interface IdentityRule {
  identity: string;
  tool: string;
  decision: string;
  created_at: string;
  updated_at: string;
}

const $ = <T extends HTMLElement>(sel: string): T => document.querySelector(sel) as T;
const esc = (s: unknown): string =>
  String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string,
  );

/// A name or an address, escaped, with places it may break onto a second line.
///
/// `claude-desktop-on-the-mac-mini` is one word to the browser, so in a narrow column it is either
/// cut off or split in the middle of "desktop". A `<wbr>` after each separator lets it wrap where a
/// person would, and copying the text still gives the name exactly.
///
/// No lookbehind in the pattern: WebKit before Safari 16.4 rejects one as a syntax error, which
/// would take the whole script with it.
const brk = (s: unknown): string =>
  String(s ?? "")
    .replace(/[-_/.:@]+(?=[^-_/.:@])/g, "$&\0")
    .split("\0")
    .map(esc)
    .join("<wbr>");

/// The arrow on a row that opens. Drawn rather than typed: the `▸` it replaces came out 10px high.
/// The stylesheet turns it from the row's own `aria-expanded`, so it can never disagree with it.
const TWIST = `<svg class="twist" viewBox="0 0 20 20" aria-hidden="true"><path d="M7.5 4.5l5.5 5.5-5.5 5.5"/></svg>`;

/// The colour a logged decision or status earns, as one of the three meanings the stylesheet
/// knows: `ok` ran, `waiting` needs a person, `bad` did not happen. Anything unrecognised gets
/// no colour rather than a guessed one — a grey pill is honest, a wrong-coloured one is not.
///
/// This exists because the class used to be the raw string the core logs, interpolated straight
/// into `class="pill ${decision}"`. That worked for exactly three of the eleven values. The core
/// writes `ask→allowed` and `ask→denied` for a call a person ruled on, plus `timeout`,
/// `shutdown`, `unauthorized`, `protocol` and `unknown_tool` — none of which matched a selector,
/// so a refused call and a replayed one rendered identically. The arrow values could never have
/// matched: `→` is escaped to `&#8594;` on its way into the attribute.
///
/// Note that `ask` alone is the only accent here. `ask→denied` is red: the reader is not being
/// asked to do anything about a refusal, so it is an outcome, not a pending state.
const PILL_MEANING: Record<string, "ok" | "bad" | "waiting"> = {
  // Decisions, as `Decision::as_str` writes them.
  allow: "ok",
  deny: "bad",
  ask: "waiting",
  // Decisions a held call resolves to, as `Outcome::log_decision` writes them.
  "ask→allowed": "ok",
  "ask→denied": "bad",
  // A read-only tool fired from the Debug tab, which runs without asking.
  "read-only": "ok",
  timeout: "bad",
  shutdown: "bad",
  // Calls that never reached a policy decision.
  unauthorized: "bad",
  protocol: "bad",
  unknown_tool: "bad",
  // Statuses.
  ok: "ok",
  error: "bad",
  pending: "waiting",
};

/// What each stored code means, in the words a reader would use. The codes are the core's, and
/// they stay what is logged, filtered on and copied as JSON; nobody should have to learn them.
const SAYS: Record<string, string> = {
  allow: "Allowed",
  deny: "Refused by a rule",
  ask: "Waiting for you",
  "ask→allowed": "Allowed by you",
  "ask→denied": "Refused by you",
  "read-only": "No approval needed",
  timeout: "No answer in time",
  shutdown: "Gateway stopped first",
  unauthorized: "Not let in",
  protocol: "Not understood",
  unknown_tool: "No such tool",
  ok: "Done",
  error: "Failed",
  pending: "Waiting for you",
};

/// A pill carrying the colour its own value has earned, and the words for it.
///
/// `label` is for the places where the same code answers a different question: a rule that says
/// `ask` is not waiting for anything.
function pill(value: string | null | undefined, label?: string): string {
  const text = label ?? (value ? (SAYS[value] ?? value) : "—");
  const meaning = value ? PILL_MEANING[value] : undefined;
  return `<span class="pill${meaning ? ` ${meaning}` : ""}">${esc(text)}</span>`;
}

/// The things the operator does that the log records beside the calls.
const ADMIN_SAYS: Record<string, string> = {
  "admin/gateway.pause": "Gateway paused",
  "admin/gateway.resume": "Gateway resumed",
  "admin/identity.rule": "Rule changed",
  "admin/identity.forget": "Rule removed",
  "admin/token.issue": "Token issued",
  "admin/token.revoke": "Token revoked",
  "admin/downstream.add": "Downstream added",
  "admin/tool.rename": "Tool renamed",
  "admin/tool.delete": "Tool deleted",
  "admin/tool.add": "Tool added",
  "admin/tool.describe": "Tool description changed",
  "admin/script.create": "Script added",
  "admin/script.update": "Script changed",
  "admin/script.delete": "Script deleted",
  "admin/pack.import": "Pack imported",
  "admin/publish.change": "Publishing changed",
  "admin/client.bundle": "Claude Desktop bundle saved",
  "admin/app.restart": "App restarted",
};

/// The calls that name no tool, in words. The filter finds a row by these and by the code.
const METHOD_SAYS: Record<string, string> = {
  auth: "Sign-in",
  initialize: "Connected",
  "tools/list": "Asked which tools there are",
};

/// The words for a row that names no tool, if there are any.
const inWords = (r: { tool: string | null; method: string | null }): string | undefined =>
  ADMIN_SAYS[r.method ?? ""] ?? (r.tool ? undefined : METHOD_SAYS[r.method ?? ""]);

/// Whether a row is something the operator did rather than a call. The core files it under the
/// client it was about, so without this a rule you changed for Claude reads as a call Claude made.
const isAdmin = (r: { action_type: string | null }): boolean => r.action_type === "admin";

/// Whether the decision itself ended the call, so nothing was ever sent on.
const wasStopped = (r: { decision: string | null }): boolean =>
  r.decision != null && PILL_MEANING[r.decision] === "bad";

/// Who made a call. One fired from the Debug tab says so in words: logged under the owner's
/// identity, it would otherwise read as a call an agent made.
function callerHtml(r: RequestLog): string {
  if (isAdmin(r)) return `You${r.response_json ? `: ${brk(r.response_json)}` : ""}`;
  return r.origin === "debug"
    ? `You, from Debug`
    : brk(r.identity ?? "Unknown caller");
}

/// Where a call went, for the end of a sentence. A proxy names the service, and everything else
/// ran here.
function wentTo(r: { action_type: string | null; upstream: string | null }): string {
  if (r.upstream) return brk(r.upstream);
  if (r.action_type === "exec") return "a command on this machine";
  if (r.action_type === "script") return "a script on this machine";
  return "";
}

/// "42 ms", "8.1 s", "1 min 30 s".
function took(ms: number | null): string {
  if (ms == null) return "";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1).replace(/\.0$/, "")} s`;
  const secs = Math.round(ms / 1000);
  return `${Math.floor(secs / 60)} min${secs % 60 ? ` ${secs % 60} s` : ""}`;
}

/// How a logged call ended: one pill that says it, then the detail under it.
///
/// Two pills side by side, the decision and the status, made the reader work out the sentence:
/// `ask→denied` `error` is one thing, "you refused it". A decision that stopped the call *is* the
/// outcome, so it takes the pill; one that let the call through is a detail of what came next.
function outcomeHtml(r: RequestLog, again: boolean): string {
  const stopped = wasStopped(r);
  const main = stopped ? r.decision : r.status;
  const notes = [
    r.replayed ? "Earlier result, sent again" : "",
    r.decision === "ask→allowed" ? SAYS[r.decision] : "",
    // How long a refusal took says nothing; how long a held call waited does.
    !stopped ? took(r.duration_ms) : r.decision === "timeout" ? `After ${took(r.duration_ms)}` : "",
  ].filter(Boolean);
  return `<div class="call-head">${pill(main)}${
    again && canRunAgain(r)
      ? `<button class="ghost rq-again" data-id="${r.id}">Run again…</button>`
      : ""
  }</div>${notes.length ? `<div class="meta">${notes.map(esc).join(" · ")}</div>` : ""}${
    r.error && !stopped ? `<div class="meta">${brk(r.error)}</div>` : ""
  }`;
}

/// Logged calls, newest first: the same table on Home and in the Live log.
///
/// Three questions, three columns: when, what was called and by whom, and how it ended. The nine
/// columns the log had were 299px wider than its card at the window's usual size, and the ones
/// that ran off the edge were the outcome. The rest of the record is in the dialog a row opens.
///
/// The name is a button, so the keyboard can open a row too; the row stays one big target.
function callsHtml(rows: RequestLog[], again: boolean): string {
  // Roles spelled out: in a narrow window each row is laid out as a block, and a browser stops
  // calling a table a table once its rows aren't drawn as one.
  return `<table class="calls" role="table">
    <thead><tr role="row"><th role="columnheader">When</th><th role="columnheader">Call</th><th role="columnheader">What happened</th></tr></thead>
    <tbody role="rowgroup">${rows
      .map((r) => {
        // A call the decision stopped went nowhere, though the core still notes where it was bound.
        // Nor did one answered with a result that was already here.
        const to = wasStopped(r) || r.replayed ? "" : wentTo(r);
        const words = inWords(r);
        return `<tr role="row" class="clickable" data-id="${r.id}"${r.origin === "debug" ? " data-by-hand" : ""}>
          <td role="cell" class="meta call-when">${ago(r.ts)}</td>
          <td role="cell"><button class="call-open${words ? " in-words" : ""}">${
            words ?? brk(r.tool ?? r.method ?? "Unknown call")
          }</button>
            <div class="meta">${callerHtml(r)}${to ? ` → ${to}` : ""}</div></td>
          <td role="cell">${outcomeHtml(r, again)}</td>
        </tr>`;
      })
      .join("")}</tbody></table>`;
}

/// Whether a logged call can be fired again: a tool call that did not succeed.
function canRunAgain(r: RequestLog): boolean {
  return r.status === "error" && r.method === "tools/call" && !!r.tool;
}

/// A relative time that updates itself without redrawing the screen around it.
///
/// "just now" becoming "2m ago" changes the HTML, which would make every list containing a
/// timestamp repaint on a timer — exactly what `paint` exists to avoid. Emitting only the
/// instant keeps the markup stable; `tickTimes` fills in the words afterwards, and setting
/// text on an existing node costs nothing an operator can see.
function ago(ts: string | null): string {
  if (!ts) return "";
  return `<time class="ago" data-ts="${esc(ts)}">${esc(when(ts))}</time>`;
}

/// Refresh the words inside every `ago(...)`, in place.
function tickTimes(): void {
  for (const el of Array.from(document.querySelectorAll<HTMLElement>("time.ago"))) {
    const text = when(el.dataset.ts ?? null);
    if (el.textContent !== text) el.textContent = text;
  }
}

function when(ts: string | null): string {
  if (!ts) return "";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  const secs = (Date.now() - d.getTime()) / 1000;
  if (secs < 60) return "just now";
  if (secs < 3570) return `${Math.max(1, Math.round(secs / 60))} min ago`;
  if (secs < 84600) return `${plural(Math.max(1, Math.round(secs / 3600)), "hour", "hours")} ago`;
  return moment(d, false);
}

/// "22 Dec, 10:28", with the year when it isn't this one, and seconds where a record needs them.
function moment(d: Date, seconds: boolean): string {
  const year = d.getFullYear() === new Date().getFullYear() ? {} : ({ year: "numeric" } as const);
  const day = d.toLocaleDateString("en-GB", { day: "numeric", month: "short", ...year });
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}),
  });
  return `${day}, ${time}`;
}

/// The instant a call was logged, exactly, for the dialog that shows the whole record.
function exactly(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : moment(d, true);
}

function pretty(json: string | null): string {
  if (!json) return "";
  try {
    return JSON.stringify(JSON.parse(json), null, 2);
  } catch {
    return json;
  }
}

let screen = "home";
let logFilter = "";
let statusFilter = "";

// ---- header and tray mirror ------------------------------------------------

/// "1 tool", "3 tools" — the count and the word that goes with it.
function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

async function renderHeader(): Promise<Snapshot> {
  const s = await invoke<Snapshot>("snapshot");
  const down = s.upstreams.filter((u) => !u.healthy);
  // Not green while the sentence beside it says something is wrong. A paused gateway keeps its
  // own colour: that is the operator's doing, and it outranks a service that is away.
  $("#dot").className = `dot ${s.colour === "ok" && down.length > 0 ? "degraded" : s.colour}`;
  // Tools are counted on their own rather than as "N downstreams with M tools": a downstream
  // is a script or a local command as readily as a service, and only a service has a health
  // probe, so that phrasing put every tool behind a number that counted two of them.
  const access = s.auth.includes("access") ? "Cloudflare Access and a token" : "a token";
  const parts = [
    `${s.running ? "Running" : "Paused"} on ${s.listen_addr}`,
    `callers need ${access}`,
    plural(s.tools.length, "tool", "tools"),
  ];
  // Named when it is one, because the name is the useful half of the sentence.
  if (down.length === 1) parts.push(`${down[0].name} is not answering`);
  else if (down.length > 1) parts.push(`${down.length} services are not answering`);
  $("#subtitle").textContent = parts.join(" · ");
  const badge = $("#badge");
  badge.textContent = String(s.pending);
  badge.className = s.pending > 0 ? "badge hot" : "badge";
  const pause = $<HTMLButtonElement>("#pause");
  pause.textContent = s.running ? "Pause gateway" : "Resume gateway";
  return s;
}

// ---- Painting ----------------------------------------------------------------

/// What was last written into each element, so an unchanged screen can be left alone.
///
/// Compared against the string we intended to write rather than `el.innerHTML`, which comes
/// back re-serialised by the browser — attribute order and quoting differ, so that comparison
/// would never match and every repaint would happen anyway.
const painted = new WeakMap<Element, string>();

/// Write `html` into `el`, but only if it differs from what is already there.
///
/// The window re-reads the core every five seconds. Rewriting the DOM each time throws away
/// scroll position, focus, text selection and anything expanded — for a screen where nothing
/// changed, which is almost all of them. Returning whether anything was written also keeps
/// handlers correct: the caller re-attaches them only when the elements are new, instead of
/// stacking a second listener on every surviving button.
/// Forget what was last painted here, so the next paint runs even if it produces the same HTML.
///
/// The memo below compares against the string last *written*, which is not the same thing as
/// what is on screen: typing into a field changes the DOM and not the string. So anything that
/// means "put it back how it was" has to say so — regenerating the identical HTML is a no-op,
/// and the edit stays.
function forgetPainted(el: Element): void {
  painted.delete(el);
}

/// The logged call the keyboard is on inside `el`, if it is on one.
function focusedRow(el: Element): string | null {
  const at = document.activeElement;
  return at?.matches(".call-open") && el.contains(at) ? rowOf(at) : null;
}

const rowOf = (el: Element): string | null =>
  el.closest<HTMLElement>("tr[data-id]")?.dataset.id ?? null;

/// The same for the button of a waiting card: which card, and which answer. Only ever that same
/// button again, never the one that took its place.
function focusedAnswer(el: Element): string | null {
  const at = document.activeElement;
  if (!(at instanceof HTMLButtonElement) || !at.dataset.act || !el.contains(at)) return null;
  const id = at.closest<HTMLElement>("[data-id]")?.dataset.id;
  return id ? `[data-id="${CSS.escape(id)}"] button[data-act="${at.dataset.act}"]` : null;
}

/// The button that opens a logged call, on the screen that is showing.
const callButton = (id: string): HTMLElement | null =>
  document.querySelector<HTMLElement>(`.screen:not(.hidden) tr[data-id="${CSS.escape(id)}"] .call-open`);

function paint(el: Element, html: string): boolean {
  if (painted.get(el) === html) return false;
  painted.set(el, html);
  // A repaint that does happen still should not move the page under the reader. `main` is the
  // scrolling element, not the window — the window itself does not scroll, so `window.scrollY`
  // would read zero and restore nothing.
  const scroller = document.querySelector("main");
  const y = scroller?.scrollTop ?? 0;
  // The keyboard may be on a row of the log. The row comes back as a new element, so the focus has
  // to be handed to it, or the next Tab starts again from the top of the window.
  const row = focusedRow(el);
  const answer = focusedAnswer(el);
  el.innerHTML = html;
  if (row) callButton(row)?.focus({ preventScroll: true });
  if (answer) el.querySelector<HTMLElement>(answer)?.focus({ preventScroll: true });
  if (scroller && scroller.scrollTop !== y) scroller.scrollTop = y;
  return true;
}

// ---- Home --------------------------------------------------------------------
// One picture of what this gateway is: who calls it, what it calls, and whether
// anything is moving between them right now.
//
// The motion is the point, and so is its absence. A pulse fires when a real request
// is logged — never on a timer — so an idle gateway is a still picture and a busy one
// is visibly busy. A loop running regardless would look identical in both cases,
// which is worse than no animation: it would be an indicator that indicates nothing.

/// Rows on the flow, in render order, so a pulse can find the wire belonging to a caller
/// or a service without re-querying the whole screen.
let flowRows: { callers: string[]; services: string[] } = { callers: [], services: [] };

function recentHtml(rows: RequestLog[]): string {
  if (rows.length === 0) {
    return `<div class="card">
      <h3>Recent calls</h3>
      <div class="meta">Nothing yet. Calls appear here as clients make them.</div>
    </div>`;
  }
  return `<div class="card">
    <h3>Recent calls</h3>
    ${callsHtml(rows.slice(0, 6), false)}
  </div>`;
}

/// The same dialog the Live log opens, from the six rows on the board.
///
/// Wired separately because this table is painted on its own — the flow above it animates
/// itself into place, so the two cannot share a repaint — but it is the same question being
/// asked of the same record, and answering it differently in two places would be the reason
/// somebody stops trusting either.
function wireRecent(): void {
  for (const tr of Array.from(
    document.querySelectorAll<HTMLTableRowElement>("#home-recent tr.clickable"),
  )) {
    tr.addEventListener("click", () => void showRequest(Number(tr.dataset.id)));
  }
}

/// How far apart the board's pieces arrive. Under the 30-80ms band that reads as a group
/// assembling rather than a queue forming.
const STAGGER_MS = 45;

/// The board: one chip in the middle, everything that talks to it around the edge.
///
/// It is drawn as a real layout rather than a picture — every tile is a button that goes to the
/// screen where you do something about it, so the diagram is the navigation rather than an
/// illustration beside it. The traces are drawn afterwards, by measuring where the tiles
/// actually landed: their widths depend on the text, and a hand-placed line would be wrong the
/// moment an identity had a longer name than the one it was drawn for.
function flowHtml(snap: Snapshot, clients: Client[], access: Access): string {
  // Callers worth drawing: anything holding a live token, plus the owner. A client whose every
  // token is revoked is not currently a caller, and drawing it would overstate.
  const callers = clients.filter(
    (c) => c.identity === access.owner || c.tokens.some((t) => !t.revoked_at),
  );
  flowRows = {
    callers: callers.map((c) => c.identity),
    services: snap.upstreams.map((u) => u.name),
  };

  const left = callers.length
    ? callers
        .map((c, i) => {
          const allowed = c.rules.filter((r) => r.decision === "allow");
          const what = allowed.some((r) => r.tool === "*")
            ? "Every tool"
            : `${allowed.length} tool${allowed.length === 1 ? "" : "s"}`;
          return tile({
            icon: c.identity === access.owner ? "key" : "client",
            label: c.identity,
            sub: c.identity === access.owner ? "Super token" : what,
            goto: "upstream",
            focus: `client:${c.identity}`,
            attr: `data-caller="${esc(c.identity)}"`,
            delay: i * STAGGER_MS,
          });
        })
    : [emptyTile("No clients yet", "Issue a token", "upstream")];

  const right = snap.upstreams.length
    ? snap.upstreams
        .map((u, i) => {
          const n = snap.tools.filter((t) => t.upstream === u.name).length;
          return tile({
            icon: u.kind.toLowerCase().includes("mcp") ? "mcp" : "api",
            // Its short name, the one every other screen and the log use. The address is on
            // Downstream, one press away, where there is room for all of it.
            label: u.name,
            sub: u.healthy ? plural(n, "tool", "tools") : "Not answering",
            dot: u.healthy ? "ok" : "bad",
            goto: "actions",
            focus: `service:${u.name}`,
            attr: `data-service="${esc(u.name)}"`,
            delay: i * STAGGER_MS,
          });
        })
    : [emptyTile("No services yet", "Add a downstream", "actions")];

  // Inside the chip rather than on a rail of their own: these are not things the gateway talks
  // to, they are parts of it. Drawing them as four more nodes with four more traces said the
  // gateway called out to its own live log.
  //
  // Each carries its word. It used to appear only under the pointer, which left four pictures to
  // guess at, and nothing at all to somebody using the keyboard's eye rather than the mouse.
  const inside = [
    { icon: "token", label: "Tokens", goto: "upstream", focus: "tokens" },
    { icon: "script", label: "Tools", goto: "actions", focus: "downstream" },
    { icon: "globe", label: "Reach", goto: "network" },
    { icon: "log", label: "Log", goto: "log" },
  ]
    .map(
      (a) => `<button class="chip-act" data-goto="${esc(a.goto)}"
        ${a.focus ? `data-focus="${esc(a.focus)}"` : ""} aria-label="Open ${esc(a.label)}">
        ${ICONS[a.icon] ?? ""}
        <span class="chip-act-name">${esc(a.label)}</span>
      </button>`,
    )
    .join("");

  const gateAt =
    Math.max(0, Math.max(callers.length, snap.upstreams.length) - 1) * STAGGER_MS + 150;

  return `<div class="card board-card">
    <div class="board${snap.running ? "" : " paused"}">
      <svg class="board-wires" aria-hidden="true"></svg>
      <div class="rail left">
        <div class="rail-head">Upstream</div>
        <div class="rail-cols">${columns(left)}</div>
      </div>
      <div class="chip" id="flow-hub" style="--d:${gateAt}ms">
        <div class="chip-die">
          <div class="chip-core">
            <div class="chip-name" title="${snap.running ? "Listening" : "Paused"}">
              <span class="dot ${snap.running ? "ok" : "paused"}"></span>MCP Gatehound
            </div>
            <div class="chip-meta">${esc(snap.listen_addr)}</div>
            ${snap.pending ? `<span class="pill hot">${snap.pending} waiting</span>` : ""}
            <div class="chip-actions">${inside}</div>
          </div>
        </div>
      </div>
      <div class="rail right">
        <div class="rail-head">Downstream</div>
        <div class="rail-cols">${columns(right)}</div>
      </div>
    </div>
  </div>`;
}

/// Split a rail into columns. Past seven a rail is taller than the chip beside it, and a
/// twentieth client would run off the card; two short columns is the same information in a
/// shape that fits.
///
/// Two, not three: three columns of 132px plus their gaps is wider than the track a rail gets
/// at any window size this app is used at, and the third ran off the side of the card.
function columns(tiles: string[]): string {
  const per = Math.max(7, Math.ceil(tiles.length / 2));
  const out: string[] = [];
  for (let i = 0; i < tiles.length; i += per) {
    out.push(`<div class="rail-col">${tiles.slice(i, i + per).join("")}</div>`);
  }
  return out.join("");
}

/// One tile on the board: the name, and one line about it.
///
/// All of the name. It used to be cut to one line with the rest behind a hover, so two services
/// at one address, or two clients called claude-something, looked the same until pointed at.
function tile(o: {
  icon: string;
  label: string;
  sub: string;
  goto: string;
  /// Its own health, when it has one. A service that is not answering says so on itself — the
  /// gateway's light is about the gateway.
  dot?: Dot;
  /// A key the destination screen knows how to find and open. Without it a click lands you on
  /// the right screen and leaves you to hunt for the row you asked about.
  focus?: string;
  attr?: string;
  delay: number;
}): string {
  return `<div class="tile-slot" ${o.attr ?? ""} style="--d:${o.delay}ms">
    <button class="tile" data-goto="${esc(o.goto)}" ${o.focus ? `data-focus="${esc(o.focus)}"` : ""}
      aria-label="${esc(o.label)}, ${esc(o.sub)}. Open in ${esc(TAB_NAMES[o.goto] ?? o.goto)}">
      <span class="tile-icon">${ICONS[o.icon] ?? ""}${
        o.dot ? `<span class="dot ${o.dot} tile-dot"></span>` : ""
      }</span>
      <span class="tile-text">
        <span class="tile-label">${brk(o.label)}</span>
        <span class="tile-sub${o.dot === "bad" ? " bad" : ""}">${esc(o.sub)}</span>
      </span>
    </button>
  </div>`;
}

function emptyTile(label: string, sub: string, goto: string): string {
  return `<div class="tile-slot" style="--d:0ms">
    <button class="tile empty-tile" data-goto="${esc(goto)}">
      <span class="tile-icon">${ICONS.plus}</span>
      <span class="tile-text">
        <span class="tile-label">${esc(label)}</span>
        <span class="tile-sub">${esc(sub)}</span>
      </span>
    </button>
  </div>`;
}

const TAB_NAMES: Record<string, string> = {
  home: "Home",
  upstream: "Upstream",
  actions: "Downstream",
  network: "Network",
  log: "Live log",
  debug: "Debug",
};

/// Line icons, one weight, drawn on a 20x20 box. Inline because half a dozen files of two
/// hundred bytes each is half a dozen requests to save nothing.
const ICONS: Record<string, string> = {
  client: `<svg viewBox="0 0 20 20"><rect x="2.5" y="4" width="15" height="10" rx="1.6"/><path d="M7 17h6M10 14v3"/></svg>`,
  key: `<svg viewBox="0 0 20 20"><circle cx="7" cy="10" r="3.2"/><path d="M10.2 10H17M14.4 10v2.6M17 10v2"/></svg>`,
  mcp: `<svg viewBox="0 0 20 20"><rect x="2.5" y="3" width="15" height="14" rx="2"/><path d="M6 7.5h8M6 10.5h8M6 13.5h4"/></svg>`,
  api: `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="7.2"/><path d="M2.8 10h14.4"/><path d="M10 2.8c1.9 2 2.9 4.5 2.9 7.2s-1 5.2-2.9 7.2c-1.9-2-2.9-4.5-2.9-7.2s1-5.2 2.9-7.2z"/></svg>`,
  token: `<svg viewBox="0 0 20 20"><path d="M10 2.6l6 2.6v4.4c0 3.6-2.5 6.4-6 7.8-3.5-1.4-6-4.2-6-7.8V5.2z"/><path d="M7.6 10l1.8 1.8 3.2-3.4"/></svg>`,
  script: `<svg viewBox="0 0 20 20"><path d="M7.4 5.6L3.6 10l3.8 4.4M12.6 5.6L16.4 10l-3.8 4.4M11.2 4.4l-2.4 11.2"/></svg>`,
  globe: `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="7.2"/><path d="M2.8 10h14.4"/><path d="M10 2.8c1.9 2 2.9 4.5 2.9 7.2s-1 5.2-2.9 7.2"/><path d="M10 2.8c-1.9 2-2.9 4.5-2.9 7.2s1 5.2 2.9 7.2"/></svg>`,
  log: `<svg viewBox="0 0 20 20"><path d="M4 5.5h12M4 10h12M4 14.5h7"/></svg>`,
  plus: `<svg viewBox="0 0 20 20"><path d="M10 4.5v11M4.5 10h11"/></svg>`,
};

/// Send one dot down a wire. Called from a real request, never from a timer.
///
/// A fresh element per call rather than restarting one animation: two requests a moment
/// apart are two dots, and retargeting a single keyframe animation would make the second
/// one snap back to the start.
/// Send a spark along one trace.
///
/// A dash swept along the measured path rather than a dot positioned by hand: the traces bend,
/// and anything travelling them has to bend with them.
/// Send a spark along one trace. Returns how long it will take, so the next leg can start when
/// this one actually arrives rather than after a guessed interval.
function pulse(sel: string, kind: string, delayMs: number): number {
  const path = document.querySelector<SVGPathElement>(`.trace-spark${sel}`);
  if (!path) return 0;
  const ms = Number(path.dataset.ms) || 700;
  window.setTimeout(() => {
    path.classList.remove("run", "ok", "err", "held");
    // Reading a layout property between removing and adding restarts the animation; without it
    // a second call while the first is still running would be ignored.
    void path.getBoundingClientRect();
    path.style.animationDuration = `${ms}ms`;
    path.classList.add("run", kind);
    const done = (): void => path.classList.remove("run", kind);
    path.addEventListener("animationend", done, { once: true });
  }, delayMs);
  return delayMs + ms;
}

/// Briefly mark a node as part of the call in flight.
/// Every tile is a way in to the screen that owns it.
function wireBoard(): void {
  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".board [data-goto]"))) {
    b.addEventListener("click", () => {
      const focus = b.dataset.focus ?? null;
      // Arrive closed. You clicked a node to find out where it lives, not to read everything
      // inside it — so the row is scrolled to and marked, and opening it is the next thing you
      // choose rather than something already done for you.
      //
      // Set before navigating, not after: changing it from inside the render that was meant to
      // show it means asking for another render from within one, which the refresh guard
      // queues, and the mark lands on an element the queued repaint then throws away.
      if (focus) {
        const [kind, ...rest] = focus.split(":");
        const key = rest.join(":");
        if (kind === "client") expandedClients.delete(key);
        if (kind === "service") expanded.delete(key);
      }
      pendingFocus = focus;
      void show(b.dataset.goto!);
    });
  }
}

/// What the next render should scroll to and mark, set by a click on the board.
///
/// Held rather than acted on immediately because the destination screen has not been painted
/// yet: `show` switches tabs and starts a refresh, and the row being asked for does not exist
/// until that finishes.
let pendingFocus: string | null = null;

/// Open, scroll to and briefly mark the thing a board click asked for.
///
/// Expanding first matters: a client and a service are both collapsed rows, and scrolling to a
/// closed one lands you on a header with the answer still hidden underneath it.
function applyPendingFocus(): void {
  const want = pendingFocus;
  if (!want) return;
  pendingFocus = null;

  const [kind, ...rest] = want.split(":");
  const key = rest.join(":");
  const head = (sel: string): HTMLElement | null => {
    const el = document.querySelector<HTMLElement>(sel);
    return el?.closest<HTMLElement>(".card") ?? el;
  };

  switch (kind) {
    case "client":
      markArrival(head(`.svc-head[data-client="${CSS.escape(key)}"]`));
      break;
    case "service":
      markArrival(head(`.svc-head[data-key="${CSS.escape(key)}"]`));
      break;
    case "tokens":
      markArrival(document.querySelector("#identities .card"));
      break;
    case "downstream":
      markArrival(document.querySelector("#downstream-list"));
      break;
  }
}

/// Whether to animate a scroll. Read at the moment of use rather than cached, because the
/// system setting can change while the window is open.
function scrollBehaviour(): ScrollBehavior {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
}

/// What the next paint should bring into view, as a selector.
///
/// Held rather than acted on because revealing something repaints: the row or button you
/// clicked is thrown away and rebuilt, so scrolling to it here would scroll to an element
/// already detached from the page. A selector that matches nothing after the paint costs
/// nothing — it clears itself and the screen does not move, which is what makes it safe to set
/// from a button whose click might not reveal anything after all.
let pendingReveal: string | null = null;

/// Fields worth landing on. Deliberately not buttons: the first focusable thing in a card is
/// sometimes "Delete", and arriving on it with the keyboard makes Enter dangerous.
const FIELDS =
  'input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled])';

/// Bring what was just revealed into view and leave the keyboard on it.
///
/// `block: "nearest"` and not "center": something already fully on screen must not move at
/// all, and something hanging half off the bottom should rise by exactly the half that was
/// missing. Centring everything you touch turns a page you are reading into one that jumps.
/// The card is what gets scrolled to, because what you opened it for is inside it.
function applyPendingReveal(): void {
  const sel = pendingReveal;
  if (!sel) return;
  pendingReveal = null;
  const el = document.querySelector<HTMLElement>(sel);
  if (!el) return;
  const card = el.closest<HTMLElement>(".card") ?? el;

  // What to bring into view. A row head is only half of what was revealed — the body it just
  // opened is underneath — so for those the unit is the whole card. Everything else is asked
  // for by name and is the unit itself: scrolling its card instead lands you at the top of a
  // long form when what appeared was three-quarters of the way down it.
  const isHead = el.matches('[role="button"][tabindex]');
  const unit = isHead ? card : el;

  // Where to put the keyboard. A field if there is one — inside what was revealed first, then
  // anywhere in its card — and otherwise the region itself, made reachable programmatically
  // without joining the tab order. Deliberately never a button: the first focusable thing in a
  // card is sometimes "Delete", and arriving on it makes Enter dangerous.
  let target = el.matches(`${FIELDS}, [tabindex]`)
    ? el
    : (el.querySelector<HTMLElement>(FIELDS) ?? card.querySelector<HTMLElement>(FIELDS) ?? card);

  // `nearest` is right for anything that fits: already on screen means do not move, half off
  // means rise by exactly the half that was missing. For something taller than the window
  // `nearest` settles on whichever edge is closer, which put the top of a long form above the
  // fold — so those start at the top instead, where you would begin reading them.
  const room = document.querySelector("main")?.clientHeight ?? window.innerHeight;
  const box = unit.getBoundingClientRect();
  const fits = box.height <= room;

  // Starting at the top puts everything below one screenful out of sight, and the keyboard
  // must not be one of those things: the pack panel's first field is its consent checkbox,
  // most of a page down, and focusing it unseen makes Space agree to something you cannot
  // read. Where the field will not make the cut, the region takes focus instead — reachable
  // programmatically without joining the tab order, and announced on arrival.
  if (!fits && target !== unit && target.getBoundingClientRect().top - box.top > room - 48) {
    target = unit;
  }
  if (!target.matches(`${FIELDS}, [tabindex]`)) target.tabIndex = -1;

  // Focus first and without its own scroll: focusing scrolls the element into view by itself,
  // to wherever the browser likes, and the deliberate scroll below would then be a second
  // competing move rather than the only one.
  target.focus({ preventScroll: true });
  unit.scrollIntoView({ block: fits ? "nearest" : "start", behavior: scrollBehaviour() });
}

/// Let any button say what it puts on screen.
///
/// Clicking something that reveals a component and then leaving the reader to find it is the
/// same failure whether the component is a folded row, a form, or a panel further down the
/// page — so this is one rule rather than a line in every handler. Capture phase, because the
/// button's own handler repaints the screen synchronously: a listener that ran after it would
/// set the request for a paint that had already happened.
document.addEventListener(
  "click",
  (e) => {
    const b = (e.target as HTMLElement | null)?.closest<HTMLElement>("[data-reveals]");
    if (b) pendingReveal = b.dataset.reveals!;
  },
  true,
);

/// Wire a row that opens and closes.
///
/// These rows are `div`s rather than `button`s because they carry a health dot, pills and a
/// line of detail — content a button has no business containing. `role="button"` on the markup
/// promises the keyboard contract a real button would have had; this is where that promise is
/// kept.
function onToggle(el: HTMLElement, run: () => void): void {
  el.addEventListener("click", run);
  el.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    e.preventDefault(); // Space scrolls the page otherwise.
    run();
  });
}

function markArrival(el: HTMLElement | null): void {
  if (!el) return;
  el.scrollIntoView({ block: "center", behavior: scrollBehaviour() });
  el.classList.remove("arrived");
  void el.getBoundingClientRect();
  el.classList.add("arrived");
  window.setTimeout(() => el.classList.remove("arrived"), 1500);
}

/// Draw the traces once the tiles have landed.
///
/// Measured, not declared. Tile widths come from their text, the rails wrap differently at
/// different window widths, and a line placed by hand would be wrong the first time somebody
/// had a long hostname. Runs after every paint of the board and on resize.
function drawBoard(): void {
  const board = document.querySelector<HTMLElement>(".board");
  const svg = board?.querySelector<SVGSVGElement>(".board-wires");
  const chip = board?.querySelector<HTMLElement>(".chip");
  if (!board || !svg || !chip) return;

  const b = board.getBoundingClientRect();
  svg.setAttribute("viewBox", `0 0 ${b.width} ${b.height}`);
  const rel = (r: DOMRect) => ({
    l: r.left - b.left,
    r: r.right - b.left,
    t: r.top - b.top,
    bo: r.bottom - b.top,
    cx: r.left + r.width / 2 - b.left,
    cy: r.top + r.height / 2 - b.top,
  });
  const chipBox = rel(chip.getBoundingClientRect());

  // How far from the chip every trace on a side turns. One shared column rather than the
  // midpoint of each gap: a fanout is a bundle leaving the package together and splitting once,
  // and turning each trace in a different place made a set of unrelated zigzags out of it.
  const BREAKOUT = 30;

  type Leg = { d: string; attr: string; delay: number };
  const legs: Leg[] = [];

  for (const side of ["left", "right"] as const) {
    const slots = Array.from(board.querySelectorAll<HTMLElement>(`.rail.${side} .tile-slot`));
    const busX = side === "left" ? chipBox.l - BREAKOUT : chipBox.r + BREAKOUT;

    const pins = assignPins(
      slots.map((el) => rel(el.getBoundingClientRect()).cy),
      chipBox.t + 12,
      chipBox.bo - 12,
    );
    slots.forEach((el, i) => {
      const t = rel(el.getBoundingClientRect());
      const pinY = pins[i];
      const pinX = side === "left" ? chipBox.l : chipBox.r;
      const tileX = side === "left" ? t.r : t.l;
      // Drawn from whichever end a request starts at, because everything that travels a trace
      // travels it in path order: a client calls in, the gate calls out. Drawing both sides
      // from the chip made the left rail's drift and sparks run backwards, out of the gate and
      // into the caller.
      legs.push({
        d:
          side === "left"
            ? bus([tileX, t.cy], busX, [pinX, pinY], "h", true)
            : bus([pinX, pinY], busX, [tileX, t.cy], "h", false),
        attr: el.dataset.caller
          ? `data-caller="${el.dataset.caller}"`
          : el.dataset.service
            ? `data-service="${el.dataset.service}"`
            : "",
        delay: i * STAGGER_MS,
      });
    });
  }

  // Rebuilt only when the *set* of traces changes. When it is the same traces at new
  // coordinates — which is every resize — the existing paths are re-pointed in place, so a
  // dash part-way along one keeps going and follows the new geometry instead of vanishing and
  // starting again from the chip.
  const signature = legs.map((l) => l.attr).join("|") + `#${legs.length}`;
  const paths = svg.querySelectorAll<SVGPathElement>(".trace");
  if (signature !== drawnSignature || paths.length !== legs.length) {
    drawnSignature = signature;
    paint(
      svg,
      legs
        .map(
          (l) =>
            `<path class="trace" d="${l.d}" style="--d:${l.delay}ms"/>` +
            `<path class="trace-drift" d="${l.d}" style="animation-delay:-${(l.delay * 7) % 3200}ms"/>` +
            `<path class="trace-spark" ${l.attr} d="${l.d}"/>`,
        )
        .join(""),
    );
  } else {
    const drifts = svg.querySelectorAll<SVGPathElement>(".trace-drift");
    const sparks = svg.querySelectorAll<SVGPathElement>(".trace-spark");
    legs.forEach((l, i) => {
      paths[i].setAttribute("d", l.d);
      drifts[i].setAttribute("d", l.d);
      sparks[i].setAttribute("d", l.d);
    });
  }

  // Length in user units, which only the browser knows. The spark is one dash crossing the
  // whole path, so its duration has to come from how long that path actually is: a fixed one
  // would cross a short trace and a long one in the same time, at different speeds.
  for (const path of Array.from(svg.querySelectorAll<SVGPathElement>("path"))) {
    const len = Math.max(1, Math.round(path.getTotalLength()));
    path.style.setProperty("--len", String(len));
    // The sweep's far endpoint, written out rather than computed as `calc(-1 * var(--len))` in
    // the keyframe. Chrome substitutes the var but keeps the result as an unresolved `calc(-93px)`,
    // and it will not interpolate `34px` → `calc(…)`: the animation silently degrades to discrete
    // and the spark teleports from one end to the other at the halfway point instead of sweeping.
    // Measured — see `spark.mjs`. A plain number has nothing to leave unresolved.
    path.style.setProperty("--len-neg", String(-len));
    if (path.classList.contains("trace-spark")) {
      path.dataset.ms = String(Math.round(len / SPARK_SPEED));
    }
  }
}

/// Pixels per millisecond for a call's spark. The idle drift runs at 0.075 — 18px every 240ms,
/// set in CSS because a repeating pattern needs no measurement — so a call moves six times
/// faster than the traffic it travels with and visibly overtakes it.
const SPARK_SPEED = 0.45;

/// Which traces are currently drawn, so a resize can re-point them rather than replace them.
let drawnSignature = "";

/// Where each trace meets the chip.
///
/// Evenly fanning the pins down the edge made every trace bend, including the ones whose tile
/// sat exactly level with the chip. So each pin wants to be at its own tile's height — that
/// trace is then dead straight — and only gives way when two would land on top of each other:
/// two lines meeting at one pixel read as one line that forked.
///
/// The nudging is the standard two-pass spread. Push down until nothing is closer than the
/// minimum, and if that runs off the bottom edge, push back up. Both passes clamp, so a rail
/// with more tiles than the edge can hold compresses evenly rather than spilling off it.
function assignPins(wanted: number[], lo: number, hi: number): number[] {
  const MIN_GAP = 11;
  // Solved in top-to-bottom order, then put back where it came from: the tiles are laid out in
  // columns, so DOM order is not height order and spreading by index would shuffle them.
  const order = wanted.map((y, i) => ({ y, i })).sort((a, b) => a.y - b.y);
  const out = order.map((o) => Math.min(hi, Math.max(lo, o.y)));

  for (let k = 1; k < out.length; k++) {
    out[k] = Math.max(out[k], out[k - 1] + MIN_GAP);
  }
  if (out.length && out[out.length - 1] > hi) {
    out[out.length - 1] = hi;
    for (let k = out.length - 2; k >= 0; k--) {
      out[k] = Math.min(out[k], out[k + 1] - MIN_GAP);
    }
  }

  const result = new Array<number>(wanted.length);
  order.forEach((o, k) => (result[o.i] = out[k]));
  return result;
}

/// A trace from a pin on the chip, out to a shared turn column, along it, and into a tile.
///
/// `axis` is the direction it leaves the chip: `h` for the side rails, `v` for the one
/// underneath. Corners are quarter-arcs, clamped by both runs so an arc can never be larger
/// than the segment it has to fit inside — a radius that overshoots draws a stub connecting
/// nothing, which is exactly what the first version of this did.
function bus(
  from: [number, number],
  busAt: number,
  to: [number, number],
  axis: "h" | "v",
  reversed = false,
): string {
  // The geometry is the same either way round; only the order of the points changes. Building
  // it once and reversing keeps the two directions from drifting apart.
  const [ax, ay] = reversed ? to : from;
  const [zx, zy] = reversed ? from : to;
  const along = axis === "h" ? zy - ay : zx - ax;
  const pts: [number, number][] = [];
  if (Math.abs(along) < 1) {
    pts.push([ax, ay], [zx, zy]);
    return polyline(pts, reversed);
  }

  const out = axis === "h" ? busAt - ax : busAt - ay;
  const r = Math.max(0, Math.min(9, Math.abs(along) / 2, Math.abs(out) / 2));
  const so = Math.sign(out);
  const sa = Math.sign(along);

  const seq: string[] =
    axis === "h"
      ? [
          `${ax},${ay}`,
          `L${busAt - r * so},${ay}`,
          `Q${busAt},${ay} ${busAt},${ay + r * sa}`,
          `L${busAt},${zy - r * sa}`,
          `Q${busAt},${zy} ${busAt + r * so},${zy}`,
          `L${zx},${zy}`,
        ]
      : [
          `${ax},${ay}`,
          `L${ax},${busAt - r * so}`,
          `Q${ax},${busAt} ${ax + r * sa},${busAt}`,
          `L${zx - r * sa},${busAt}`,
          `Q${zx},${busAt} ${zx},${busAt + r * so}`,
          `L${zx},${zy}`,
        ];
  const forward = `M${seq.join(" ")}`;
  return reversed ? reversePath(axis, busAt, [ax, ay], [zx, zy], r, so, sa) : forward;
}

/// The same run, emitted from the other end.
///
/// An SVG path has a direction, and everything that travels it — the drift, a call's spark —
/// follows that direction. A caller's trace has to start at the caller.
function reversePath(
  axis: "h" | "v",
  busAt: number,
  a: [number, number],
  z: [number, number],
  r: number,
  so: number,
  sa: number,
): string {
  const [ax, ay] = a;
  const [zx, zy] = z;
  if (axis === "h") {
    return (
      `M${zx},${zy} L${busAt + r * so},${zy}` +
      ` Q${busAt},${zy} ${busAt},${zy - r * sa}` +
      ` L${busAt},${ay + r * sa}` +
      ` Q${busAt},${ay} ${busAt - r * so},${ay}` +
      ` L${ax},${ay}`
    );
  }
  return (
    `M${zx},${zy} L${zx},${busAt + r * so}` +
    ` Q${zx},${busAt} ${zx - r * sa},${busAt}` +
    ` L${ax + r * sa},${busAt}` +
    ` Q${ax},${busAt} ${ax},${busAt - r * so}` +
    ` L${ax},${ay}`
  );
}

function polyline(pts: [number, number][], reversed: boolean): string {
  const p = reversed ? [...pts].reverse() : pts;
  return `M${p[0][0]},${p[0][1]} L${p[1][0]},${p[1][1]}`;
}

function light(sel: string, delayMs: number): void {
  const el = document.querySelector<HTMLElement>(sel);
  if (!el) return;
  window.setTimeout(() => {
    el.classList.add("lit");
    window.setTimeout(() => el.classList.remove("lit"), 600);
  }, delayMs);
}

/// Trace one logged request across the picture: caller to gateway, then gateway to the
/// service it reached. The second leg waits for the first, because that is the order it
/// happened in and the whole point is to show the path.
function traceRequest(row: RequestLog): void {
  if (screen !== "home") return;
  // Named rather than left blank. The success case used to be the empty string, which read
  // fine as a class suffix and threw the moment anything asked classList to add it.
  const kind =
    row.status === "error" ? "err" : row.decision === "deny" || row.decision === "ask" ? "held" : "ok";

  const caller = row.identity ?? "";
  // When the first leg actually arrives, rather than after a fixed interval. Trace lengths
  // depend on where the tiles landed and change with the window, so a hardcoded hand-off made
  // the second leg start before or after the first finished, depending on the window size.
  let arrives = 0;
  if (caller && flowRows.callers.includes(caller)) {
    arrives = pulse(`[data-caller="${CSS.escape(caller)}"]`, kind, 0);
    light(`.tile-slot[data-caller="${CSS.escape(caller)}"]`, 0);
  }
  light("#flow-hub", Math.max(0, arrives - 120));

  // Denied and held calls never reach a service, so nothing should suggest they did.
  const service = row.upstream ?? "";
  if (kind === "ok" && service && flowRows.services.includes(service)) {
    const lands = pulse(`[data-service="${CSS.escape(service)}"]`, kind, arrives);
    light(`.tile-slot[data-service="${CSS.escape(service)}"]`, Math.max(0, lands - 150));
  }
}

async function renderHome(snap: Snapshot): Promise<void> {
  const [rules, access, recent, pending] = await Promise.all([
    invoke<IdentityRule[]>("identities"),
    invoke<Access>("access"),
    // Excluded in SQL, not here: six rows fetched and then filtered would go empty the moment
    // somebody edited half a dozen rules, which is exactly when the screen matters least.
    invoke<RequestLog[]>("requests", { limit: 6, excludeAdmin: true }),
    invoke<Pending[]>("pending"),
  ]);
  // Two containers, painted separately. The flow animates itself into place on the way in, and
  // a shared paint would replay that entrance every time a call landed in the list underneath —
  // the topology jumping about because something unrelated scrolled. Split, the list repaints
  // on its own and the diagram stays where it is.
  paint(
    $("#home"),
    `<div id="approvals"></div><div id="home-flow"></div><div id="no-approvals"></div><div id="home-recent"></div>`,
  );
  if (paint($("#home-flow"), flowHtml(snap, clientsOf(rules, access), access))) {
    wireBoard();
    // After layout, not during it: the traces are measured off where the tiles ended up.
    requestAnimationFrame(drawBoard);
    watchBoard();
  }
  // Above the picture while something waits. It is the one thing here with a clock running on it
  // and the reason to open this window; under the picture, the buttons that answer it were below
  // the fold at the window's usual size and a screen away at its smallest. With nothing waiting,
  // the line that says so goes under the picture, where it takes no attention.
  if (paint($("#approvals"), pending.map(approvalCard).join(""))) wireApprovals();
  paint($("#no-approvals"), pending.length ? "" : NOTHING_WAITING);
  if (paint($("#home-recent"), recentHtml(recent))) wireRecent();
}

// ---- Approvals -------------------------------------------------------------

/// Two of an empty state's three parts, and the third deliberately absent: approvals arrive on
/// their own, so there is no action that fills this. A button here would have to invent one.
const NOTHING_WAITING = `<div class="empty">
    <h4>Nothing is waiting for you.</h4>
    <p>A call from a client with no rule for that tool is held here until you decide.</p>
  </div>`;

/// One held call.
///
/// A call fired from the Debug tab gets the same card with two differences. It says who fired
/// it, so it is not mistaken for a client asking; and it offers only the one-off answers,
/// because the core writes no rule from such a hold — "Always allow" there would be a button
/// that quietly did the same as "Allow once".
function approvalCard(p: Pending): string {
  const byHand = p.origin === "debug";
  return `
      <div class="card approval" data-id="${esc(p.id)}">
        <h3>${
          byHand
            ? `You fired <code>${brk(p.tool)}</code> from Debug`
            : `<code>${brk(p.identity)}</code> wants to run <code>${brk(p.tool)}</code>`
        }</h3>
        <div class="meta">Asked ${ago(p.ts)}${
          byHand
            ? ". This tool is not marked read-only, so it waits for a fresh answer every time it is fired by hand. Your answer covers this call only."
            : ""
        }</div>
        ${
          // Wrapped, never scrolled sideways: this is what the reader is saying yes to, and the
          // end of a long path is the part that says which file.
          payloadHtml(pretty(p.args_preview))
        }
        <div class="row answers">
          <span><button class="primary" data-act="allow_once">Allow once</button>
          ${byHand ? "" : `<button data-act="allow_always">Always allow this</button>`}</span>
          <span><button class="ghost" data-act="reject">Reject</button>
          ${byHand ? "" : `<button class="danger" data-act="reject_always">Never allow this</button>`}</span>
        </div>
      </div>`;
}

/// What each approval button says while it is working.
///
/// Resolving a call goes to the core and back, which is the 200ms–2s band: the control that was
/// pressed carries the wait, and nothing else on the screen changes. No spinner and no overlay —
/// an action scoped to one button is reported on that button.
const RESOLVING_LABEL: Record<Resolution, string> = {
  allow_once: "Allowing…",
  allow_always: "Allowing…",
  reject: "Rejecting…",
  reject_always: "Rejecting…",
};

/// How long a card must have been where it is before its buttons answer.
///
/// A card arrives on its own and pushes the page down, so a click already on its way to something
/// else can land on "Always allow this", which writes a rule. The same goes for the next card
/// sliding up into the place of one just answered.
const SETTLE_MS = 600;

/// The cards each place last showed, and since when. Redrawing the same cards, because "1 min ago"
/// became "2 min ago", moves nothing and so starts no new wait.
const cardsIn = new Map<string, { ids: string; since: number }>();

function wireApprovals(where = "#approvals"): void {
  const ids = [...$(where).querySelectorAll<HTMLElement>("[data-id]")].map((c) => c.dataset.id).join(" ");
  if (cardsIn.get(where)?.ids !== ids) cardsIn.set(where, { ids, since: performance.now() });
  const drawnAt = cardsIn.get(where)!.since;
  $(where).querySelectorAll<HTMLButtonElement>("button[data-act]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (performance.now() - drawnAt < SETTLE_MS) return;
      const id = btn.closest<HTMLElement>("[data-id]")!.dataset.id!;
      const resolution = btn.dataset.act as Resolution;
      // Every button in the card goes disabled — the card is deciding one thing, so a second
      // press on a sibling is not a different action, it is a race. Only the pressed one changes
      // its label, because it is the one that says what is happening.
      btn.closest<HTMLElement>(".card")!
        .querySelectorAll("button")
        .forEach((b) => (b.disabled = true));
      const pressed = btn.textContent;
      btn.textContent = RESOLVING_LABEL[resolution] ?? "Working…";
      try {
        await invoke("resolve", { id, resolution });
      } catch (e) {
        // The refresh below repaints from scratch on success, so restoring the label only
        // matters on the path where it does not — a failed resolve leaves the card in place,
        // and a card stuck on "Allowing…" reads as still working.
        // The buttons come back too: when the card's markup is unchanged `paint` skips the
        // repaint, so a card left disabled here stays dead with no way to try again (CHE-385).
        btn.textContent = pressed;
        btn.closest<HTMLElement>(".card")!
          .querySelectorAll("button")
          .forEach((b) => (b.disabled = false));
        void say(String(e));
      }
      await refresh();
    });
  });
}

// ---- Live log --------------------------------------------------------------

/// Whether a word is being put together in the filter, as Chinese is.
let composing = false;

async function renderLog(): Promise<void> {
  const rows = await invoke<RequestLog[]>("requests", { limit: 300 });
  const filtered = rows.filter((r) => {
    const hay = `${r.identity ?? ""} ${r.tool ?? ""} ${r.method ?? ""} ${inWords(r) ?? ""}`.toLowerCase();
    return (
      (!logFilter || hay.includes(logFilter.toLowerCase())) &&
      (!statusFilter || r.status === statusFilter)
    );
  });

  const html = `
    <div class="card">
    <div class="filters">
      <input id="logq" aria-label="Filter the log" placeholder="Client, tool or method" value="${esc(logFilter)}">
      <select id="logstatus" aria-label="Which results">
        <option value=""${statusFilter === "" ? " selected" : ""}>Every result</option>
        <option value="ok"${statusFilter === "ok" ? " selected" : ""}>Done</option>
        <option value="error"${statusFilter === "error" ? " selected" : ""}>Failed or refused</option>
      </select>
      <span class="meta">${filtered.length} of ${rows.length}</span>
    </div>
    ${
      filtered.length === 0
        ? // Two different states that had been sharing one sentence. "Nothing has happened yet"
          // and "your filter excluded everything" want opposite things from the reader: the
          // first wants them to go and make a call, the second wants them to widen the filter.
          // Offering "Clear filters" to someone with an empty log is noise; withholding it from
          // someone with 300 rows and a typo is the whole problem.
          rows.length === 0
          ? `<div class="empty">
               <h4>No requests yet.</h4>
               <p>Calls appear here as they arrive. Point a client at the gateway and make one.</p>
             </div>`
          : `<div class="empty">
               <h4>No requests match this filter.</h4>
               <p>${rows.length} request${rows.length === 1 ? " is" : "s are"} logged, but none match what you have narrowed to.</p>
               <div class="row"><button class="primary" id="logclear">Clear filters</button></div>
             </div>`
        : callsHtml(filtered, true)
    }</div>`;
  // The log redraws by itself too, and half a Chinese word would be thrown away with the box. It is
  // drawn as soon as the word is finished.
  if (composing && document.activeElement?.id === "logq") return;

  // Every letter typed redraws this card, box and all, so the keyboard goes back to the new box
  // with the caret where it was. Without this the filter took one letter and then stopped.
  const at = document.activeElement;
  const held = at && ["logq", "logstatus", "logclear"].includes(at.id) ? at.id : null;
  const caret = at instanceof HTMLInputElement && held ? at.selectionStart : null;
  if (!paint($("#log"), html)) return;

  const q = $<HTMLInputElement>("#logq");
  // Clear filters goes away once it has been pressed; the box it emptied is the next thing to use.
  if (held) $(held === "logstatus" ? "#logstatus" : "#logq")?.focus({ preventScroll: true });
  if (caret != null) q?.setSelectionRange(caret, caret);

  const filter = (e: Event): void => {
    if ((e as InputEvent).isComposing) return; // half a word is not a filter yet
    logFilter = (e.target as HTMLInputElement).value;
    void renderLog();
  };
  q?.addEventListener("input", filter);
  q?.addEventListener("compositionstart", () => (composing = true));
  q?.addEventListener("compositionend", (e) => {
    composing = false;
    filter(e);
  });
  $<HTMLSelectElement>("#logstatus")?.addEventListener("change", (e) => {
    statusFilter = (e.target as HTMLSelectElement).value;
    void renderLog();
  });
  // The empty state's one action, and it clears both filters rather than the one the reader most
  // recently touched — "clear" that leaves a filter on is the button not doing what it says.
  $<HTMLButtonElement>("#logclear")?.addEventListener("click", () => {
    logFilter = "";
    statusFilter = "";
    void renderLog();
  });
  document.querySelectorAll<HTMLTableRowElement>("#log tr.clickable").forEach((tr) => {
    tr.addEventListener("click", () => void showRequest(Number(tr.dataset.id)));
  });
  // Inside a row that opens the request, so the click must stop here: one press, one action.
  document.querySelectorAll<HTMLButtonElement>("#log .rq-again").forEach((b) => {
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      void runAgain(Number(b.dataset.id));
    });
  });
}

/// The arguments or the response, whole.
///
/// No height cap and no Show all. Both were guarding against a payload burying the dialog's
/// buttons, and the dialog's footer is sticky, so there was nothing left to guard: all the cap
/// did was hide the end of what somebody opened the dialog to read, behind a second click.
function payloadHtml(text: string): string {
  return `<pre class="payload">${esc(text) || "—"}</pre>`;
}

/// One logged request, in full.
///
/// A dialog rather than a card appended under the table: the table is three hundred rows long
/// and refreshes itself every five seconds, so a panel at the bottom was somewhere you had to
/// be sent to and which moved while you read it. A request is also a finished thing — read it
/// and close it — which is what a dialog is for.
/// A request the open one points at, to open once it closes — "Fired again from #12".
let nextRequest: number | null = null;

async function showRequest(id: number): Promise<void> {
  let row: RequestLog | null;
  try {
    row = await invoke<RequestLog | null>("request_detail", { id });
  } catch (e) {
    void say(String(e));
    return;
  }
  if (!row) return;
  const r = row;
  await stepModal(
    `Request #${r.id}`,
    "xl",
    () => `<div class="meta">${esc(exactly(r.ts))} · ${isAdmin(r) ? "You" : esc(r.identity ?? "Unknown caller")}${
      r.client_name && !isAdmin(r) ? ` · ${esc(r.client_name)}` : ""
    }${
      // Which token, not just which identity: one identity can hold several, and after one is
      // revoked this is the only thing that says which of them made the call.
      r.token_id ? ` · token <code>${esc(r.token_id)}</code>` : ""
    }</div>

      <table class="kv"><tbody>
        <tr><td class="meta">Method</td><td><code>${esc(r.method ?? "—")}</code></td></tr>
        ${r.tool ? `<tr><td class="meta">Tool</td><td><code>${esc(r.tool)}</code></td></tr>` : ""}
        ${
          r.origin === "debug"
            ? `<tr><td class="meta">Fired by</td><td>You, from the Debug tab. No client made this call.${
                   r.replay_of != null
                     ? ` <button id="rq-orig" class="ghost">Fired again from #${r.replay_of}</button>`
                     : ""
                 }</td></tr>`
            : ""
        }
        <tr><td class="meta">Decision</td><td>${pill(r.decision)}</td></tr>
        <tr><td class="meta">${
          // A failed call may have been turned back here, by its limit or its arguments.
          r.status === "error" && !wasStopped(r) && wentTo(r) ? "Meant for" : "Went to"
        }</td><td>${
          isAdmin(r)
            ? "Nowhere. This is something you did, not a call."
            : wasStopped(r)
              ? `Nowhere. It was stopped first${wentTo(r) ? `; it was meant for ${wentTo(r)}` : ""}.`
              : r.replayed
                ? "Nowhere this time."
                : wentTo(r) || "Nowhere. The gateway answered it itself."
        }</td></tr>
        <tr><td class="meta">Outcome</td><td>
          ${pill(r.status)}${
            r.replayed
              ? ` <span class="meta">the first result, sent again</span>`
              : ""
          }${r.duration_ms != null ? ` <span class="meta">in ${took(r.duration_ms)}</span>` : ""}
        </td></tr>
      </tbody></table>

      ${r.error ? `<div class="notice error"><strong>${esc(r.error)}</strong></div>` : ""}

      <h4>Arguments</h4>
      <div class="meta">As the caller sent them, with secrets redacted and long values cut.</div>
      ${payloadHtml(pretty(r.args_json))}

      <h4>Response</h4>
      <div class="meta">Truncated, and not kept past the log's retention window.</div>
      ${payloadHtml(pretty(r.response_json))}

      <div class="row modal-foot">
        <button id="rq-copy" class="ghost">Copy as JSON</button>
        ${canRunAgain(r) ? `<button id="rq-again">Run again…</button>` : ""}
        <button id="rq-done" class="primary">Done</button>
      </div>`,
    () => {
      $("#rq-done")?.addEventListener("click", () => endStep());
      $("#rq-again")?.addEventListener("click", () => {
        endStep();
        void runAgain(r.id);
      });
      $("#rq-orig")?.addEventListener("click", () => {
        nextRequest = r.replay_of;
        endStep();
      });
      // The whole row, because what gets pasted into a bug report is never only the half you
      // happened to have selected.
      $("#rq-copy")?.addEventListener("click", (e) =>
        void copy(JSON.stringify(r, null, 2), e.currentTarget as HTMLElement),
      );
    },
  );
  if (nextRequest != null) {
    const next = nextRequest;
    nextRequest = null;
    await showRequest(next);
  }
}

// ---- Debug -----------------------------------------------------------------
// Fire any tool by hand and see exactly what came back.
//
// Not a second way in. The core runs a fire through the same path a client's call takes —
// policy, Approvals, rate limits, idempotency keys and the action's own guards — over the
// window's own IPC, with no listener of its own. A tool not marked read-only waits in Approvals
// every time it is fired from here, whatever any rule says; its card shows on this screen as
// well as on Home, because this is where the person who pressed Fire is looking.

interface Fired {
  log_id: number | null;
  decision: string;
  duration_ms: number;
  ok: boolean;
  response: unknown;
  error: string | null;
  code: string | null;
}

/// What the form holds. Kept here rather than read back off the DOM, so a repaint puts it back.
let debugDraft: {
  tool: string;
  args: string;
  /// The logged request "Run again" filled this from.
  replayOf: number | null;
  /// What the log could not give back: arguments it cut short or redacted.
  notes: string[];
} = { tool: "", args: "{}", replayOf: null, notes: [] };

/// The arguments the form last filled in by itself, so changing tool can tell whether the
/// reader has typed anything that a fresh template would throw away.
let debugTemplate = "{}";
let debugArgsError: string | null = null;
let debugFiring = false;
let debugResult: {
  tool: string;
  replayOf: number | null;
  fired: Fired | null;
  /// The fire never reached the tool — the gateway is paused, say.
  error: string | null;
} | null = null;
/// Put the keyboard in the arguments once the screen has painted. Set by "Run again", which
/// arrives here to have them checked.
let debugFocusArgs = false;

/// A blank value for each required argument, of the type the schema asks for. Optional ones
/// are left out: an empty string is still a value, and a tool may treat it as one.
function argsTemplate(t: ToolInfo | undefined): string {
  const props = t?.schema?.properties ?? {};
  const blank: Record<string, unknown> = {};
  for (const name of t?.schema?.required ?? []) {
    const kind = props[name]?.type;
    blank[name] =
      kind === "number" || kind === "integer"
        ? 0
        : kind === "boolean"
          ? false
          : kind === "array"
            ? []
            : kind === "object"
              ? {}
              : "";
  }
  return JSON.stringify(blank, null, 2);
}

/// The arguments a tool takes, as a reference beside the box they are typed into.
function argumentsReference(t: ToolInfo | undefined): string {
  const props = Object.entries(t?.schema?.properties ?? {});
  if (!t) return "";
  if (props.length === 0) return `<div class="meta">Takes no arguments. Fire it with <code>{}</code>.</div>`;
  const required = new Set(t.schema?.required ?? []);
  return `<table class="kv"><tbody>${props
    .map(
      ([name, p]) => `<tr>
        <td><code>${esc(name)}</code></td>
        <td class="meta">${esc(p.type ?? "any")} · ${required.has(name) ? "required" : "optional"}${
          p.description ? ` — ${esc(p.description)}` : ""
        }</td>
      </tr>`,
    )
    .join("")}</tbody></table>`;
}

function debugFormHtml(snap: Snapshot, tools: ToolInfo[], held: boolean): string {
  const t = tools.find((x) => x.name === debugDraft.tool);
  const missing = debugDraft.tool && !t;
  const options =
    tools
      .map(
        (x) =>
          `<option value="${esc(x.name)}"${x.name === debugDraft.tool ? " selected" : ""}>${esc(x.name)}</option>`,
      )
      .join("") +
    (missing
      ? `<option value="${esc(debugDraft.tool)}" selected>${esc(debugDraft.tool)} (not on this gateway)</option>`
      : "");
  const replay =
    debugDraft.replayOf == null
      ? ""
      : `<div class="notice${debugDraft.notes.length ? " warn" : ""}">
           <strong>Filled from request #${debugDraft.replayOf}, which failed.</strong>
           ${debugDraft.notes.map((n) => `<div class="meta">${esc(n)}</div>`).join("")}
           <div class="meta">Check the arguments, then fire. The new call is logged as fired by you, and linked to #${debugDraft.replayOf}.</div>
         </div>`;
  const label = debugFiring ? (held ? "Waiting for your answer…" : "Firing…") : "Fire";
  return `<div class="card">
    <h3>Fire a tool</h3>
    <div class="meta">
      It takes the same path as a client's call: policy, Approvals, rate limits and the tool's own
      checks. The call is logged, and marked as fired by you.
    </div>
    ${replay}
    <table class="kv"><tbody>
      <tr>
        <td class="meta"><label for="dbg-tool">Tool</label></td>
        <td><select id="dbg-tool">${options}</select>
          ${t?.description ? `<div class="meta">${esc(t.description)}</div>` : ""}</td>
      </tr>
      <tr>
        <td class="meta">When you fire it</td>
        <td>${
          !t
            ? `<span class="meta">This tool is not on this gateway any more, so the call will fail.</span>`
            : t.read_only
              ? `<span class="pill">Only reads</span> <span class="meta">Runs at once.</span>`
              : `<span class="pill">Can change things</span> <span class="meta">Waits in Approvals every time, whatever the rules say. If it only reads, mark it <code>read_only = true</code> in the config file.</span>`
        }</td>
      </tr>
    </tbody></table>

    <h4><label for="dbg-args">Arguments</label></h4>
    <div class="field${debugArgsError ? " invalid" : ""}">
      <textarea id="dbg-args" class="script-edit-area debug-args" spellcheck="false"${
        debugArgsError ? ` aria-invalid="true" aria-describedby="dbg-args-error"` : ""
      }>${esc(debugDraft.args)}</textarea>
      ${debugArgsError ? `<div class="error" id="dbg-args-error" role="alert">${esc(debugArgsError)}</div>` : ""}
    </div>
    ${argumentsReference(t)}

    <div class="row">
      <button id="dbg-fire" class="primary"${debugFiring || !snap.running ? " disabled" : ""}>${label}</button>
      ${snap.running ? "" : `<span class="meta">The gateway is paused. Resume it to fire a tool.</span>`}
    </div>
  </div>`;
}

function debugResultHtml(): string {
  const r = debugResult;
  if (!r) return "";
  if (!r.fired) {
    return `<div class="notice error" role="alert">
      <strong>The call was not made.</strong>
      <div class="meta">${esc(r.error)}</div>
    </div>`;
  }
  const f = r.fired;
  return `<div class="card">
    <h3>Result</h3>
    <table class="kv"><tbody>
      <tr><td class="meta">Tool</td><td><code>${esc(r.tool)}</code></td></tr>
      <tr><td class="meta">Decision</td><td>${pill(f.decision)}</td></tr>
      <tr><td class="meta">Outcome</td><td>${pill(f.ok ? "ok" : "error")}${
        f.code ? ` <code>${esc(f.code)}</code>` : ""
      } <span class="meta">in ${took(f.duration_ms)}</span></td></tr>
      <tr><td class="meta">Logged as</td><td>${
        f.log_id != null
          ? `<button id="dbg-open" class="ghost" data-id="${f.log_id}">Request #${f.log_id}</button>`
          : `<span class="meta">The log could not be written.</span>`
      }${r.replayOf != null ? ` <span class="meta">fired again from #${r.replayOf}</span>` : ""}</td></tr>
    </tbody></table>
    ${f.error ? `<div class="notice error" role="alert"><strong>${esc(f.error)}</strong></div>` : ""}
    ${
      f.ok
        ? `<h4>Response</h4>
           <div class="meta">Whole, as the tool returned it. The log keeps a redacted, shortened copy.</div>
           ${payloadHtml(JSON.stringify(f.response, null, 2))}`
        : ""
    }
  </div>`;
}

/// The reader is typing arguments, and a repaint would throw the cursor away.
function debugIsBeingEdited(): boolean {
  const el = document.activeElement;
  const form = document.querySelector("#debug-form");
  return !!form && el instanceof HTMLElement && form.contains(el) && isTyping(el);
}

async function renderDebug(snap: Snapshot): Promise<void> {
  const tools = [...snap.tools].sort((a, b) => a.name.localeCompare(b.name));
  if (tools.length === 0 && !debugDraft.tool) {
    // Two of the three parts and the one action: there is nothing to fire until a tool exists,
    // and the place that makes one is Downstream.
    if (paint(
      $("#debug"),
      `<div class="empty">
         <h4>No tools to fire.</h4>
         <p>This gateway exposes no tools yet. Add a downstream and choose what it exposes.</p>
         <div class="row"><button class="primary" id="dbg-add">Go to Downstream</button></div>
       </div>`,
    )) {
      $("#dbg-add")?.addEventListener("click", () => void show("actions"));
    }
    return;
  }
  if (!debugDraft.tool) {
    debugDraft.tool = tools[0].name;
    debugTemplate = debugDraft.args = argsTemplate(tools[0]);
  }
  const held = (await invoke<Pending[]>("pending")).filter((p) => p.origin === "debug");

  paint(
    $("#debug"),
    `<div id="debug-form"></div><div id="debug-held"></div><div id="debug-result"></div>`,
  );
  if (!debugIsBeingEdited() && paint($("#debug-form"), debugFormHtml(snap, tools, held.length > 0))) {
    wireDebugForm(snap);
  }
  if (paint($("#debug-held"), held.map(approvalCard).join(""))) wireApprovals("#debug-held");
  if (paint($("#debug-result"), debugResultHtml())) {
    $("#dbg-open")?.addEventListener("click", (e) =>
      void showRequest(Number((e.currentTarget as HTMLElement).dataset.id)),
    );
  }
  if (debugFocusArgs) {
    debugFocusArgs = false;
    const area = document.querySelector<HTMLTextAreaElement>("#dbg-args");
    if (area) {
      area.focus({ preventScroll: true });
      area.scrollIntoView({ block: "nearest", behavior: scrollBehaviour() });
    }
  }
}

function wireDebugForm(snap: Snapshot): void {
  const select = $<HTMLSelectElement>("#dbg-tool");
  select?.addEventListener("change", async () => {
    const name = select.value;
    // A template replacing what somebody typed is their work gone, so ask first.
    const typed = debugDraft.args.trim() !== debugTemplate.trim();
    if (typed && !(await ask(`Replace the arguments you typed with a blank set for ${name}?`))) {
      select.value = debugDraft.tool;
      return;
    }
    debugTemplate = argsTemplate(snap.tools.find((t) => t.name === name));
    // A different tool is not a replay of the call it was filled from any more.
    debugDraft = { tool: name, args: debugTemplate, replayOf: null, notes: [] };
    debugArgsError = null;
    await refresh();
    $<HTMLSelectElement>("#dbg-tool")?.focus();
  });
  $<HTMLTextAreaElement>("#dbg-args")?.addEventListener("input", (e) => {
    debugDraft.args = (e.target as HTMLTextAreaElement).value;
  });
  $<HTMLButtonElement>("#dbg-fire")?.addEventListener("click", () => void fireDebug());
}

async function fireDebug(): Promise<void> {
  let args: unknown;
  try {
    args = JSON.parse(debugDraft.args);
  } catch (e) {
    args = undefined;
    debugArgsError = `These arguments are not valid JSON (${String(e).replace(/^SyntaxError: /, "")}). Write an object, like {"path": "Notes/a.md"}, or {} for none.`;
  }
  if (args !== undefined && (args === null || typeof args !== "object" || Array.isArray(args))) {
    debugArgsError = `Arguments are an object, like {"path": "Notes/a.md"}, or {} for none.`;
    args = undefined;
  }
  if (args === undefined) {
    await refresh();
    document.querySelector<HTMLTextAreaElement>("#dbg-args")?.focus();
    return;
  }
  if (
    debugDraft.args.includes("«redacted»") &&
    !(await ask(
      "The arguments still contain «redacted», which the log wrote in place of a secret. The tool will receive that text as the value. Fire anyway?",
    ))
  ) {
    return;
  }
  debugArgsError = null;
  debugFiring = true;
  debugResult = null;
  const tool = debugDraft.tool;
  const replayOf = debugDraft.replayOf;
  await refresh();
  try {
    const fired = await invoke<Fired>("fire_tool", { tool, arguments: args, replayOf });
    debugResult = { tool, replayOf, fired, error: null };
  } catch (e) {
    debugResult = { tool, replayOf, fired: null, error: String(e) };
  } finally {
    debugFiring = false;
  }
  await refresh();
  // The answer is what the reader pressed Fire for, so take them to it.
  document
    .querySelector("#debug-result > *")
    ?.scrollIntoView({ block: "nearest", behavior: scrollBehaviour() });
}

/// "Run again" on a failed call: the Debug tab, filled in from the log.
///
/// Filled in rather than fired straight away, because the log is not a recording. It keeps the
/// first 4 KB of the arguments with secret-looking values replaced, so what it holds is not
/// always what was sent — and a write fired from a guess would be worse than no button.
async function runAgain(id: number): Promise<void> {
  let r: RequestLog | null;
  try {
    r = await invoke<RequestLog | null>("request_detail", { id });
  } catch (e) {
    void say(String(e));
    return;
  }
  if (!r?.tool) return;
  const notes: string[] = [];
  let args = r.args_json ?? "{}";
  try {
    args = JSON.stringify(JSON.parse(args), null, 2);
  } catch {
    notes.push(
      "The log keeps only the first 4 KB of a call's arguments, and these were cut short. Complete them before you fire.",
    );
  }
  if (args.includes("«redacted»")) {
    notes.push(
      "The log hides secret-looking values as «redacted». Put the real values back before you fire.",
    );
  }
  debugDraft = { tool: r.tool, args, replayOf: r.id, notes };
  debugTemplate = args;
  debugArgsError = null;
  debugResult = null;
  debugFocusArgs = true;
  const form = document.querySelector("#debug-form");
  if (form) forgetPainted(form);
  await show("debug");
}

// ---- Downstream ------------------------------------------------------------

/// Services the operator has expanded. Held here rather than in the DOM so it survives a
/// repaint, and so opening one is not undone by the next five-second read.
const expanded = new Set<string>();

/// Everything this gateway calls, with the tools bound to each folded away underneath it.
///
/// One list, on purpose. Scripts used to have a card of their own below the services, which
/// made a file on disk look like a different kind of thing from an MCP server — when from a
/// caller's side they are the same thing exactly: something out there that the gateway calls,
/// with tools on it. The split also filed a script's tools under "Local commands", nowhere
/// near the file they run, so the one screen that should answer "what does this tool do?"
/// answered it in two places that did not mention each other.
///
/// Grouped rather than listed flat because a tool only means anything next to the thing it
/// calls — and a flat table of every tool across everything is the part that got long first.

/// The key standing for "not from any downstream service" — a tool that runs a local command.
///
/// It becomes a `data-key` attribute and is read back out to decide which row is expanded, so
/// it is a prefixed name rather than a sentinel: a NUL does not survive that round trip
/// intact, and an upstream genuinely called `local` should not collide with it either.
const LOCAL_KEY = "local:commands";

/// The same shape for a script's row. Prefixed for the same reason, and so an upstream and a
/// script may share a name without sharing a row.
function scriptKey(name: string): string {
  return `script:${name}`;
}

/// One row: a thing the gateway calls, and what it exposes.
interface DownstreamRow {
  key: string;
  title: string;
  /// Where it is, for a service. A script and a command are here.
  address?: string;
  sub: string;
  tools: ToolInfo[];
  /// Set only for an upstream, which is the only kind with a health probe.
  healthy?: boolean;
  /// Set only for a script, which has a file to show as well as tools.
  script?: ScriptView;
  /// Rendered after the title in the head.
  pills?: string;
}

function downstreamHtml(snap: Snapshot, configFile: string, scripts: ScriptView[]): string {
  const groups = new Map<string, ToolInfo[]>();
  for (const t of snap.tools) {
    // A script-backed tool belongs to its file, not to the local catch-all.
    const key = t.upstream ?? (t.script ? scriptKey(t.script) : LOCAL_KEY);
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(t);
  }
  /// Claim a group for a row, so what is left at the end is what no row accounted for.
  const take = (key: string): ToolInfo[] => {
    const g = groups.get(key) ?? [];
    groups.delete(key);
    return g;
  };

  const rows: DownstreamRow[] = snap.upstreams.map((u) => ({
    key: u.name,
    // The short name first: it is what the log, the picture and the config file all say. The
    // address goes under it, where it has the row's whole width and can be read to its end.
    title: u.name,
    address: u.target,
    sub: u.kind,
    tools: take(u.name),
    healthy: u.healthy,
  }));

  for (const sc of scripts) {
    const worst = worstOf(sc.findings);
    rows.push({
      key: scriptKey(sc.name),
      title: sc.name,
      // `origin` already reads as a phrase — "written here", "from pack 'x'" — so it is not
      // dressed up any further here.
      sub: `Script, ${sc.origin}`,
      tools: take(scriptKey(sc.name)),
      script: sc,
      pills:
        `<span class="pill">${esc(sc.interpreter)}</span>` +
        (sc.sandboxed ? `<span class="pill ok">Sandboxed</span>` : "") +
        (worst ? `<span class="sev sev-${worst}">${SEVERITY_LABEL[worst]}</span>` : "") +
        (sc.problem ? `<span class="sev sev-danger">Changed on disk</span>` : ""),
    });
  }

  // Local commands front no service and no file of ours, so they get a row of their own rather
  // than vanishing. Last, because it is the catch-all rather than a thing you added.
  if (groups.has(LOCAL_KEY)) {
    rows.push({
      key: LOCAL_KEY,
      title: "Local commands",
      sub: "Run on this machine; arguments never pass through a shell",
      tools: take(LOCAL_KEY),
    });
  }
  // Whatever is still unclaimed names an upstream or a script this screen does not have. The
  // config and the scripts on disk are read separately, so a save can land between the two.
  // Show it rather than drop it: a tool missing from this list is how you stop trusting it.
  for (const [key, tools] of groups) {
    rows.push({ key, title: key, sub: "Not in the config that was last read", tools });
  }

  // One card, not two: what the list is for, then how to add to it. The config file's own words
  // for these things are the config file's business.
  const intro = `<div class="card" id="downstream-list">
      <h3>What this gateway can call</h3>
      <div class="meta">
        Every service, script and command behind this gateway, with the tools each one gives your
        clients. Open a row to rename a tool, export it or take it away.
      </div>
      <div class="row">
        <button id="c-open" class="primary">Add a downstream…</button>
        <button id="pack-pick" class="ghost">Import a pack…</button>
      </div>
      <div class="meta where">Saved in <code>${brk(configFile)}</code></div>
    </div>`;

  if (rows.length === 0) {
    return (
      intro +
      `<div class="card">
        <div class="meta">Nothing yet. Add another MCP server, a REST API, a script you write or a local command, or import a pack.</div>
      </div>`
    );
  }

  const body = rows
    .map((r) => {
      const open = expanded.has(r.key);
      const tools = r.tools.length
        ? `<table class="fit" role="table">
             <tbody role="rowgroup">${r.tools.map(toolRow).join("")}</tbody>
           </table>
           <div class="meta">
             A client reads each name and description. Changing them changes nothing about what a
             tool does or where it goes.
           </div>`
        : `<div class="meta">${
            r.script
              ? `Nothing calls this script yet. <b>Expose as a tool</b>, below, is what makes it
                 callable.`
              : "No tools exposed from this one yet."
          }</div>`;

      return `<div class="card">
        <div class="row svc-head" data-key="${esc(r.key)}" role="button" tabindex="0"
             aria-expanded="${open}">
          ${TWIST}
          ${
            r.healthy === undefined
              ? `<span class="dot-gap"></span>`
              : `<span class="dot ${r.healthy ? "ok" : "bad"}"
                       title="${r.healthy ? "Answering" : "Not answering its health probe"}"></span>`
          }
          <span class="svc-name"><code>${brk(r.title)}</code>${
            r.address ? `<span class="meta">${brk(r.address)}</span>` : ""
          }</span>
          <span class="svc-facts">${
            r.healthy === false ? `<span class="pill bad">Not answering</span>` : ""
          }${r.pills ?? ""}<span class="meta">${brk(r.sub)} · ${plural(r.tools.length, "tool", "tools")}</span></span>
        </div>
        <div class="${open ? "" : "hidden"}">
          ${r.script ? scriptProblemHtml(r.script) : ""}${tools}${
            r.script ? scriptFileHtml(r.script) : ""
          }
        </div>
      </div>`;
    })
    .join("");

  return intro + body;
}

/// What the Downstream screen last read from the core, so a local edit can redraw without
/// going back for it. Reading a script means reading and scanning every file on disk, which is
/// far too much work to sit between a dropdown and its own options changing.
let cachedConfigPath = "";
let cachedScripts: ScriptView[] = [];
/// When those files were last read. Re-reading is how "changed on disk" is noticed, so it has
/// to happen — but it is disk work, and the five-second safety net was doing it twelve times a
/// minute for a screen sitting still. Arriving on the screen or changing something clears this
/// and reads immediately; an idle screen settles for twice a minute.
let scriptsReadAt = 0;
const SCRIPT_REREAD_MS = 30_000;

/// Read the scripts from disk again on the next paint of this screen.
function scriptsAreStale(): void {
  scriptsReadAt = 0;
}

async function renderActions(snap: Snapshot): Promise<void> {
  if (actionsAreBeingEdited()) return;
  const fresh = scriptsReadAt > 0 && Date.now() - scriptsReadAt < SCRIPT_REREAD_MS;
  const [configFile, scriptList] = await Promise.all([
    invoke<string>("config_path"),
    fresh ? Promise.resolve(cachedScripts) : invoke<ScriptView[]>("scripts"),
  ]);
  cachedConfigPath = configFile;
  cachedScripts = scriptList;
  if (!fresh) scriptsReadAt = Date.now();
  paintActions(snap, configFile, scriptList);
}

/// Redraw the screen from what is already in hand.
///
/// Everything about a half-built connection is local: which kind, which fields, which tools.
/// None of it lives in the core, so redrawing it should not wait on a snapshot, the config
/// path and a re-read of every script from disk — which is what going through `refresh` did,
/// and why changing Kind felt slow. Worse, if the five-second re-read happened to be in
/// flight, `refresh` dropped the request on the floor and the dropdown appeared to do nothing
/// at all until the next tick came round.
function redrawActions(): void {
  if (screen !== "actions" || !lastSnapshot) {
    void refresh();
    return;
  }
  paintActions(lastSnapshot, cachedConfigPath, cachedScripts);
  applyPendingReveal();
}

function paintActions(snap: Snapshot, configFile: string, scriptList: ScriptView[]): void {
  // The add-a-downstream flow lives in the modal now, start to finish, so this screen is only
  // ever what you already have.
  const html =
    downstreamHtml(snap, configFile, scriptList);
  if (!paint($("#actions"), html)) return;

  $("#c-open")?.addEventListener("click", () => void chooseKind());
  for (const h of Array.from(document.querySelectorAll<HTMLElement>(".svc-head[data-key]"))) {
    onToggle(h, () => {
      const key = h.dataset.key!;
      if (!expanded.delete(key)) {
        expanded.add(key);
        pendingReveal = `.svc-head[data-key="${CSS.escape(key)}"]`;
      }
      redrawActions();
    });
  }
  if (draft) wireConnectForm();
  if (scriptDraft) wireScriptEditor();
  else wireScripts(scriptList);
  wireToolFace();
  $("#pack-pick")?.addEventListener("click", () => void importPack());
}

/// Whether rebuilding this screen would throw away something half-typed. Same rule as the
/// Network screen: a URL or a token being entered outranks a five-second refresh.
// ---- modals -----------------------------------------------------------------------------
//
// Everything that used to be a window dialog happens here instead. The platform ones were
// unreliable — whether a webview draws `confirm()` is its business, and a confirmation that
// silently does not appear is worse than none — and once they were going through the native
// plugin they were reliable but foreign: a system sheet in the middle of a dark window, placed
// by the OS, styled by the OS, and incapable of holding a form.
//
// One dialog at a time, by construction: a second call while one is open waits for it.

type ModalSize = "sm" | "md" | "lg" | "xl";

interface Field {
  name: string;
  label: string;
  value?: string;
  hint?: string;
  placeholder?: string;
  multiline?: boolean;
  required?: boolean;
}

/// One option in a modal that asks which of several things you meant.
interface Choice {
  value: string;
  label: string;
  hint?: string;
}

let openModal: (() => void) | null = null;

/// Split a message written for a one-line dialog into a lead and the rest.
///
/// The existing calls are all "what is happening?\n\nwhat that means", which is exactly a title
/// and a body — so they keep reading correctly without every call site being rewritten.
function splitMessage(message: string): { lead: string; rest: string[] } {
  const parts = message.split(/\n{2,}/).map((p) => p.trim()).filter(Boolean);
  return { lead: parts[0] ?? "", rest: parts.slice(1) };
}

function fieldHtml(f: Field): string {
  const input = f.multiline
    ? `<textarea id="mf-${esc(f.name)}" rows="3" placeholder="${esc(f.placeholder ?? "")}">${esc(f.value ?? "")}</textarea>`
    : `<input id="mf-${esc(f.name)}" type="text" value="${esc(f.value ?? "")}" placeholder="${esc(f.placeholder ?? "")}" />`;
  return `<label class="modal-field">
    <span class="modal-label">${esc(f.label)}${f.required ? ` <span class="req">required</span>` : ""}</span>
    ${input}
    ${f.hint ? `<span class="modal-hint">${esc(f.hint)}</span>` : ""}
  </label>`;
}

/// Put a dialog on screen and resolve with what the operator chose.
///
/// `fields` turns it into a form; without them it is a confirmation. `cancel: null` makes it a
/// message with nothing to decline.
function showModal<T>(o: {
  title: string;
  body?: string[];
  fields?: Field[];
  choices?: Choice[];
  chosen?: string;
  /// A step that owns its own body and its own buttons. `render` returns the body; `wire` is
  /// run after every render and is handed a `redraw` for controls that change the form's shape,
  /// and a `done` to finish. Given this, `confirm`/`cancel`/`read` are not used: the body has
  /// its own footer, because a form with a "list its tools" button in the middle of it does not
  /// want a second, generic one underneath.
  render?: () => string;
  wire?: (redraw: () => void, done: (value: T | null) => void) => void;
  confirm: string;
  cancel: string | null;
  danger?: boolean;
  size?: ModalSize;
  read: (panel: HTMLElement) => T;
}): Promise<T | null> {
  const root = document.querySelector<HTMLElement>("#modal-root");
  if (!root) return Promise.resolve(null);

  // Queue rather than stack. Two dialogs at once is a question nobody can answer in order, and
  // the second would land on top of the first's focus trap.
  const previous = openModal;
  return new Promise<T | null>((resolve) => {
    const start = (): void => {
      const size =
        o.size ??
        (o.fields ? "lg" : o.choices ? "md" : (o.body?.join("").length ?? 0) > 260 ? "md" : "sm");
      const returnFocus = document.activeElement as HTMLElement | null;
      const returnRow = returnFocus?.matches(".call-open") ? rowOf(returnFocus) : null;
      const wrap = document.createElement("div");
      // Appended in its from-state, released on the next frame: that is what gives the
      // transition something to move away from.
      wrap.className = "modal-back pre";
      // built once, never repainted — a fresh node with nothing to diff against.
      wrap.innerHTML = `
        <div class="modal modal-${size}" role="${o.fields ? "dialog" : "alertdialog"}"
             aria-modal="true" aria-labelledby="modal-title">
          <h3 id="modal-title">${esc(o.title)}</h3>
          ${(o.body ?? []).map((p) => `<p class="modal-p">${esc(p)}</p>`).join("")}
          ${o.fields ? `<div class="modal-form">${o.fields.map(fieldHtml).join("")}</div>` : ""}
          ${
            o.choices
              ? `<div class="modal-form modal-choices" role="radiogroup"
                      aria-labelledby="modal-title">${o.choices
                        .map((c, i) => choiceHtml(c, o.chosen ? c.value === o.chosen : i === 0))
                        .join("")}</div>`
              : ""
          }
          ${o.render ? `<div class="modal-step"></div>` : ""}
          ${
            o.render
              ? ""
              : `<div class="modal-foot">
            ${o.cancel ? `<button class="ghost" data-act="cancel">${esc(o.cancel)}</button>` : ""}
            <button class="${o.danger ? "danger" : "primary"}" data-act="ok">${esc(o.confirm)}</button>
          </div>`
          }
        </div>`;
      root.appendChild(wrap);
      requestAnimationFrame(() => wrap.classList.remove("pre"));
      const panel = wrap.querySelector<HTMLElement>(".modal")!;

      let closed = false;
      const close = (value: T | null): void => {
        if (closed) return;
        closed = true;
        document.removeEventListener("keydown", onKey, true);
        wrap.classList.add("leaving");
        // Removed when the exit actually finishes rather than after a guessed interval, so a
        // duration change here never leaves a panel yanked out mid-transition or a dead
        // backdrop sitting over the page.
        wrap.addEventListener("transitionend", () => wrap.remove(), { once: true });
        openModal = null;
        // The log may have been redrawn while this was open; then it is the same row's new button.
        if (returnRow && !returnFocus?.isConnected) callButton(returnRow)?.focus();
        else returnFocus?.focus?.();
        resolve(value);
      };

      const onKey = (e: KeyboardEvent): void => {
        if (e.key === "Escape") {
          e.preventDefault();
          close(null);
          return;
        }
        // Enter submits, except inside a textarea where it is a newline somebody meant — and
        // except in a step, which has several fields and a primary button of its own, so a
        // global Enter would answer a question the reader has not finished reading.
        if (
          !o.render &&
          e.key === "Enter" &&
          !(e.target instanceof HTMLTextAreaElement) &&
          !e.shiftKey
        ) {
          e.preventDefault();
          close(o.read(panel));
          return;
        }
        if (e.key !== "Tab") return;
        // Focus stays inside: tabbing out of a modal and typing into the page behind it is the
        // classic way to answer a question you cannot see.
        const stops = Array.from(
          panel.querySelectorAll<HTMLElement>("button, input, textarea, select, [href]"),
        ).filter((el) => !el.hasAttribute("disabled"));
        if (stops.length === 0) return;
        const first = stops[0];
        const last = stops[stops.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      };

      document.addEventListener("keydown", onKey, true);
      panel.querySelector<HTMLElement>('[data-act="ok"]')?.addEventListener("click", () =>
        close(o.read(panel)),
      );
      panel.querySelector<HTMLElement>('[data-act="cancel"]')?.addEventListener("click", () =>
        close(null),
      );
      // The backdrop dismisses, but only when the click began on it: a drag that started inside
      // a text field and ended outside is a selection, not a decision.
      wrap.addEventListener("mousedown", (e) => {
        if (e.target === wrap) wrap.dataset.fromBackdrop = "1";
      });
      wrap.addEventListener("click", (e) => {
        if (e.target === wrap && wrap.dataset.fromBackdrop === "1") close(null);
        delete wrap.dataset.fromBackdrop;
      });

      // A step draws itself, and draws itself again whenever a control changes the shape of
      // the form — listing an upstream's tools, adding a row. Through `paint`, so an unchanged
      // body is left alone and handlers are re-attached only when the elements are new.
      if (o.render && o.wire) {
        const host = panel.querySelector<HTMLElement>(".modal-step")!;
        const redraw = (): void => {
          if (paint(host, o.render!())) {
            o.wire!(redraw, close);
            applyPendingReveal();
          }
        };
        redraw();
      }

      // A form wants the first field; a question wants its answer button.
      const focusFirst =
        panel.querySelector<HTMLElement>(".modal-choices input:checked") ??
        panel.querySelector<HTMLElement>(".modal-form input, .modal-form textarea") ??
        panel.querySelector<HTMLElement>(FIELDS) ??
        panel.querySelector<HTMLElement>('[data-act="ok"]');
      requestAnimationFrame(() => focusFirst?.focus());
      openModal = () => close(null);
    };

    if (previous) {
      previous();
      // One question at a time, in the order they were asked. Transitions retarget, so the next
      // one can begin while the last is still on its way out.
      window.setTimeout(start, 60);
    } else {
      start();
    }
  });
}

function choiceHtml(c: Choice, checked: boolean): string {
  return `<label class="modal-choice">
    <input type="radio" name="modal-choice" value="${esc(c.value)}"${checked ? " checked" : ""} />
    <span class="modal-choice-text">
      <span class="modal-choice-label">${esc(c.label)}</span>
      ${c.hint ? `<span class="modal-hint">${esc(c.hint)}</span>` : ""}
    </span>
  </label>`;
}

/// Ask which of several things the operator meant.
///
/// A dropdown inside a form is the wrong control for a choice that changes which form you are
/// filling in — picking an option should not navigate. Asking first, and separately, is what
/// keeps the form a form.
async function choose(
  title: string,
  choices: Choice[],
  o?: { body?: string[]; confirm?: string; chosen?: string },
): Promise<string | null> {
  return showModal<string>({
    title,
    body: o?.body,
    choices,
    chosen: o?.chosen,
    confirm: o?.confirm ?? "Continue",
    cancel: "Cancel",
    read: (panel) =>
      panel.querySelector<HTMLInputElement>('.modal-choices input:checked')?.value ?? "",
  });
}

/// Ask a yes/no question.
async function ask(message: string, title?: string): Promise<boolean> {
  const { lead, rest } = splitMessage(message);
  const answer = await showModal<boolean>({
    title: title ?? lead,
    body: title ? [lead, ...rest] : rest,
    confirm: "Yes",
    cancel: "Cancel",
    danger: /remove|delete|revoke|discard|never/i.test(lead),
    read: () => true,
  });
  return answer === true;
}

/// Say something and wait until it has been dismissed.
async function say(message: string, title?: string): Promise<void> {
  const { lead, rest } = splitMessage(message);
  await showModal<boolean>({
    title: title ?? lead,
    body: title ? [lead, ...rest] : rest,
    confirm: "OK",
    cancel: null,
    read: () => true,
  });
}

/// Whether this element holds something half-entered that a repaint would discard./// Whether this element holds something half-entered that a repaint would discard.
///
/// A text field does; a checkbox does not. A tick is a finished decision, and the screen has to
/// redraw to act on it — treating the box as "still being edited" left the pack consent boxes
/// tickable but inert, which is the worst possible shape for a security gate.
function isTyping(el: Element): boolean {
  if (el instanceof HTMLTextAreaElement) return true;
  if (!(el instanceof HTMLInputElement)) return false;
  return el.type !== "checkbox" && el.type !== "radio";
}

function actionsAreBeingEdited(): boolean {
  if (!$("#actions").innerHTML) return false;
  if (editingTool) return false;
  if (connDirty || scriptDirty) return true;
  const el = document.activeElement;
  return (
    el instanceof HTMLElement &&
    $("#actions").contains(el) &&
    (isTyping(el) || el instanceof HTMLSelectElement)
  );
}

// ---- Adding a downstream ---------------------------------------------------
// The same thing importing a pack produces, collected from a form instead of a file. For an
// MCP server the tool list is discovered rather than typed, because a name typed from memory
// is a name you find out was wrong on the first call.

/// `script` is a kind you choose but never a kind a draft holds: picking it hands straight
/// over to the script editor, which has its own save path. It is in this list because a script
/// *is* a downstream — a local program the gateway calls — and having it be the one you reach
/// by a different button than the other three said otherwise.
type ConnKind = "mcp" | "http" | "exec";
type KindChoice = ConnKind | "script";

interface DraftTool {
  chosen: boolean;
  name: string;
  description: string;
  /// MCP: the upstream's own tool name. HTTP: the operation these request details define.
  op: string;
  input_schema: unknown | null;
  method: string;
  path: string;
  cmd: string;
  args: string;
}

interface Draft {
  kind: ConnKind;
  name: string;
  description: string;
  url: string;
  base_url: string;
  auth: string;
  token_env: string;
  token: string;
  health_path: string;
  discovered: DraftTool[] | null;
  error: string | null;
  busy: boolean;
  tools: DraftTool[];
  on_first_call: "ask" | "deny";
  replace: boolean;
}

interface Connected {
  applied: Applied;
  config_path: string;
  missing_env: string[];
  asked_for: string[];
}

// Open only while the operator is adding something. Null closes the form.
let draft: Draft | null = null;
// Same reason the publish form has one: this screen rebuilds on a timer, and a rebuild
// mid-keystroke would throw away a URL or a token being typed.
let connDirty = false;

function blankTool(): DraftTool {
  return {
    chosen: true,
    name: "",
    description: "",
    op: "",
    input_schema: null,
    method: "GET",
    path: "",
    cmd: "",
    args: "",
  };
}

function newDraft(kind: ConnKind): Draft {
  return {
    kind,
    name: "",
    description: "",
    url: "",
    base_url: "",
    auth: "bearer",
    token_env: "",
    token: "",
    health_path: "",
    discovered: null,
    error: null,
    busy: false,
    tools: [blankTool()],
    on_first_call: "ask",
    replace: false,
  };
}

const KINDS: { value: KindChoice; label: string; hint: string }[] = [
  {
    value: "mcp",
    label: "Another MCP server",
    hint: "On this machine or anywhere else — only the URL differs. The gateway can ask it what tools it has, so you pick from a list.",
  },
  {
    value: "http",
    label: "A REST API",
    hint: "Each tool is one request: a method and a path, with {placeholders} filled from the caller's arguments and never able to escape their part of the URL.",
  },
  {
    value: "script",
    label: "A script you write",
    hint: "Your own code — Python, JavaScript or TypeScript — run by an allowlisted interpreter and never a shell. Written here, and exposed as a tool once it is saved.",
  },
  {
    value: "exec",
    label: "Local commands",
    hint: "Nothing to connect to — each tool runs a program already on this machine. Arguments are passed as a list, never through a shell.",
  },
];

/// The modal step currently showing, if the flow is in one.
///
/// A step redraws itself and finishes itself; the handlers below do not need to know which of
/// the two they are running in, only how to say "the form changed shape" and "I am done".
let stepRedraw: (() => void) | null = null;
let stepDone: ((value: null) => void) | null = null;

/// Redraw whatever is showing the draft: the step if the flow is in one, the screen otherwise.
function redrawStep(): void {
  if (stepRedraw) {
    stepRedraw();
    return;
  }
  redrawActions();
}

/// Finish the step, or clear the screen's copy of the draft if there is no step.
function endStep(): void {
  if (stepDone) {
    stepDone(null);
    return;
  }
  draft = null;
  scriptDraft = null;
  redrawActions();
}

/// Ask what is being added, then open the right thing for it.
///
/// This used to be a `<select>` inside the form, which made a dropdown navigate: choosing "a
/// script you write" replaced the form you were filling in with a different screen entirely,
/// and there was no way back to it except Cancel. A choice that decides which form you fill in
/// is a step before the form, not a control inside it.
async function chooseKind(current?: KindChoice): Promise<void> {
  const picked = await choose(
    "What are you adding?",
    KINDS.map((k) => ({ value: k.value, label: k.label, hint: k.hint })),
    {
      body: ["All four end up as the same thing: tools a client can call, through this gateway."],
      chosen: current,
    },
  );
  if (!picked) return;

  if (picked === "script") {
    draft = null;
    connDirty = false;
    // Writing the file is half the job. The other half — naming the tool that runs it — used
    // to be a separate errand you had to know to go on, from a different card.
    await openScriptEditor({ thenExpose: true });
    return;
  }
  draft = newDraft(picked as ConnKind);
  connDirty = false;
  await connectStep();
}

/// The form for the chosen kind, on the surface that asked which kind.
///
/// It used to close and hand you back to the screen, which is where a flow visibly breaks: you
/// answer a question and the thing that asked it disappears, leaving you to find what it did.
/// One surface, changing what is on it.
async function connectStep(): Promise<void> {
  const kind = KINDS.find((k) => k.value === draft?.kind);
  if (!kind) return;
  await stepModal(`Add a downstream · ${kind.label}`, "xl", () => connectBody(draft!), () =>
    wireConnectForm(),
  );
  draft = null;
  connDirty = false;
  redrawActions();
}

/// Run one step of a flow in the modal, with the handlers it needs.
///
/// `render` is re-run whenever a control changes the shape of the form, and `wire` re-attached
/// to what came back — the same contract the screens have, on the surface the flow is already
/// using.
async function stepModal(
  title: string,
  size: ModalSize,
  render: () => string,
  wire: () => void,
): Promise<void> {
  await showModal<null>({
    title,
    size,
    render,
    wire: (redraw, done) => {
      stepRedraw = redraw;
      stepDone = done;
      wire();
    },
    confirm: "",
    cancel: null,
    read: () => null,
  });
  stepRedraw = null;
  stepDone = null;
}

/// The token row, shared by the two kinds that have one.
/// Just the token. No variable name, because an app opened from Finder inherits no shell
/// environment — the same reason the app writes its own bearer token into the config rather
/// than asking for GATEHOUND_TOKEN to be exported. Offering a field that can only ever resolve
/// to nothing is worse than not offering it.
function tokenField(d: Draft): string {
  return `
    <div class="row">
      <label class="meta" data-lab>Token</label>
      <input id="c-token" type="password" class="f-wide"
             placeholder="only if the server needs one" value="${esc(d.token)}" />
    </div>
    <div class="meta">
      Stored in the config file, which lives in your own user directory. To keep it out of the
      file instead, set <code>token_env</code> on the upstream by hand — useful for
      <code>gatehound-headless</code>, which is started from a shell and does have an
      environment.
    </div>`;
}

/// The HTTP form keeps both: a REST upstream is the kind that tends to arrive as a pack, and
/// a pack names a variable rather than carrying the secret.
function tokenFields(d: Draft): string {
  return `
    <div class="row">
      <label class="meta" data-lab>Token from variable</label>
      <input id="c-tokenenv" type="text" class="f-wide"
             placeholder="e.g. TRACKER_TOKEN" value="${esc(d.token_env)}" />
    </div>
    <div class="row">
      <label class="meta" data-lab>…or paste one</label>
      <input id="c-token" type="password" class="f-wide"
             placeholder="stored in the config file" value="${esc(d.token)}" />
    </div>
    <div class="meta">
      A variable keeps the secret out of the config file, which is what makes that file safe to
      share. It is only read when the gateway is started from a shell — an app opened from
      Finder has no environment to read it from, so paste the token there instead.
    </div>`;
}

function discoveredList(d: Draft): string {
  if (d.busy) return `<div class="meta">Asking the server what it has…</div>`;
  if (!d.discovered) return "";
  if (d.discovered.length === 0) {
    return `<div class="notice"><strong>It answered, but offers no tools.</strong>
      <div class="meta">Nothing to expose. Check you pointed at the right server.</div></div>`;
  }
  return `
    <div class="meta" style="margin-top:10px">
      ${d.discovered.length} tool${d.discovered.length === 1 ? "" : "s"} offered. Tick what this
      gateway may expose — the rest stay unreachable through it, whatever the server advertises.
    </div>
    <div class="checks" id="c-picked">
      ${d.discovered
        .map(
          (t, i) => `<label class="check compact">
            <input type="checkbox" class="c-pick" data-i="${i}" ${t.chosen ? "checked" : ""} />
            <code>${esc(t.name)}</code>
            <span class="meta">${esc(t.description)}</span>
          </label>`,
        )
        .join("")}
    </div>`;
}

function manualTools(d: Draft): string {
  const rows = d.tools
    .map((t, i) => {
      const detail =
        d.kind === "http"
          ? `<input class="c-method" data-i="${i}" style="width:90px" value="${esc(t.method)}" placeholder="GET" />
             <input class="c-path f-wide" data-i="${i}" value="${esc(t.path)}" placeholder="/v1/notes/{id}" />`
          : `<input class="c-cmd" data-i="${i}" style="width:140px" value="${esc(t.cmd)}" placeholder="df" />
             <input class="c-args f-wide" data-i="${i}" value="${esc(t.args)}" placeholder="-h  (one per space)" />`;
      return `<div class="row">
        <input class="c-name" data-i="${i}" style="width:150px" value="${esc(t.name)}" placeholder="tool name" />
        ${detail}
        <button class="ghost c-drop" data-i="${i}">Remove</button>
      </div>
      <div class="row">
        <input class="c-desc f-wide" data-i="${i}" value="${esc(t.description)}"
               placeholder="what it does — the caller sees this" />
      </div>`;
    })
    .join("");
  return `${rows}<div class="row"><button id="c-add-tool" class="ghost">Add another tool</button></div>`;
}

/// What the core will store this downstream under. Mirrors `NewConnection::derived_name`, only
/// so the form can show it before saving — the value actually written is the core's. Both read
/// tests_fixtures/derived_names.json, and check-derived-names.mjs fails the build if this half
/// drifts, because a wrong preview is a lie in the place an operator looks to check.
function derivedName(d: Draft): string {
  if (d.kind === "exec") {
    const cmd = d.tools.find((t) => t.cmd.trim())?.cmd.trim() ?? "";
    return slug(cmd.split("/").pop() ?? "");
  }
  const url = (d.kind === "mcp" ? d.url : d.base_url).trim();
  const rest = url.includes("://") ? url.slice(url.indexOf("://") + 3) : url;
  const authority = (rest.split(/[/?#]/)[0] ?? "").split("@").pop() ?? "";
  const m = /^(.*?)(?::(\d+))?$/.exec(authority);
  const host = (m?.[1] ?? "").replace(/^\[|\]$/g, "");
  if (!host) return "";
  const local = ["127.0.0.1", "localhost", "0.0.0.0", "::1"].includes(host);
  return slug(local && m?.[2] ? `localhost-${m[2]}` : local ? "localhost" : host);
}

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function connectBody(d: Draft): string {
  const kind = KINDS.find((k) => k.value === d.kind)!;
  const body =
    d.kind === "mcp"
      ? `<div class="row">
           <label class="meta" data-lab>URL</label>
           <input id="c-url" type="text" class="f-wide"
                  placeholder="http://127.0.0.1:23373/mcp" value="${esc(d.url)}" />
           <button id="c-discover" class="ghost">List its tools</button>
         </div>
         ${tokenField(d)}
         ${discoveredList(d)}`
      : d.kind === "http"
        ? `<div class="row">
             <label class="meta" data-lab>Base URL</label>
             <input id="c-baseurl" type="text" class="f-wide"
                    placeholder="https://api.example.com" value="${esc(d.base_url)}" />
           </div>
           <div class="row">
             <label class="meta" data-lab>Sends the token as</label>
             <select id="c-auth">
               <option value="bearer"${d.auth === "bearer" ? " selected" : ""}>Authorization: Bearer</option>
               <option value="none"${d.auth === "none" ? " selected" : ""}>No credential</option>
             </select>
           </div>
           ${tokenFields(d)}
           <h3 style="margin-top:14px">Tools</h3>
           <div class="meta">
             One request each. <code>{placeholders}</code> in the path are filled from the
             caller's arguments and percent-encoded, so an argument cannot escape its segment.
           </div>
           ${manualTools(d)}`
        : `<h3 style="margin-top:4px">Tools</h3>
           <div class="meta">
             Each tool runs one program. Arguments are a list, never a shell line — so nothing
             a caller sends can turn into a second command.
           </div>
           ${manualTools(d)}`;

  // No heading: the modal hosting this step has one, and two would be one too many.
  return `<div id="connect-form">
    <div class="meta">${esc(kind.hint)}</div>

    <div class="row">
      <button id="c-kind-change" class="ghost">Add something else instead…</button>
    </div>

    ${body}

    <div class="meta" style="margin-top:10px">
      Stored as <code>${esc(derivedName(d) || "…")}</code> in the config file. Tools refer to it
      by that; it comes from the address, so there is nothing to invent and re-adding the same
      address updates the same entry.
    </div>

    <h3 style="margin-top:14px">The first time a client calls these</h3>
    <div class="row">
      <label class="check">
        <input type="radio" name="c-first" value="ask" ${d.on_first_call === "ask" ? "checked" : ""} />
        <span>Ask me — the call waits here for a decision</span>
      </label>
    </div>
    <div class="row">
      <label class="check">
        <input type="radio" name="c-first" value="deny" ${d.on_first_call === "deny" ? "checked" : ""} />
        <span>Deny — the tools stay invisible until I grant them below</span>
      </label>
    </div>
    <div class="meta">
      A client with no rule already asks. One holding an issued token denies everything by
      default, so choosing <em>Ask</em> writes it a rule per tool — otherwise these would simply
      never appear for it, and nothing would say why.
    </div>

    ${
      d.error
        ? `<div class="notice error" role="alert"><strong>That did not work.</strong>
             <div class="meta">${esc(d.error)}</div></div>`
        : ""
    }

    <div class="modal-foot">
      <label class="check" style="margin-right:auto">
        <input id="c-replace" type="checkbox" ${d.replace ? "checked" : ""} />
        <span class="meta">Replace anything already using these names</span>
      </label>
      <button id="c-cancel" class="ghost">Cancel</button>
      <button id="c-save" class="primary">Add downstream</button>
    </div>
  </div>`;
}

/// Read every field back out of the DOM, so the draft survives a re-render.
function readDraft(d: Draft): void {
  const val = (sel: string): string =>
    (document.querySelector(sel) as HTMLInputElement | HTMLSelectElement | null)?.value ?? "";
  d.url = val("#c-url");
  d.base_url = val("#c-baseurl");
  d.auth = val("#c-auth") || d.auth;
  d.token_env = val("#c-tokenenv");
  d.token = val("#c-token");
  d.replace = ($("#c-replace") as HTMLInputElement | null)?.checked ?? d.replace;
  const first = document.querySelector<HTMLInputElement>('input[name="c-first"]:checked');
  if (first) d.on_first_call = first.value === "deny" ? "deny" : "ask";

  for (const [cls, key] of [
    ["c-name", "name"],
    ["c-desc", "description"],
    ["c-method", "method"],
    ["c-path", "path"],
    ["c-cmd", "cmd"],
    ["c-args", "args"],
  ] as const) {
    for (const el of Array.from(document.querySelectorAll<HTMLInputElement>(`.${cls}`))) {
      const i = Number(el.dataset.i);
      if (d.tools[i]) (d.tools[i] as unknown as Record<string, string>)[key] = el.value;
    }
  }
  for (const el of Array.from(document.querySelectorAll<HTMLInputElement>(".c-pick"))) {
    const i = Number(el.dataset.i);
    if (d.discovered?.[i]) d.discovered[i].chosen = el.checked;
  }
}

/// The tools the draft would actually send.
function draftTools(d: Draft): unknown[] {
  if (d.kind === "mcp") {
    return (d.discovered ?? [])
      .filter((t) => t.chosen)
      .map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.input_schema,
        binding: "op",
        // For MCP the operation is the upstream's own tool name.
        op: t.name,
      }));
  }
  if (d.kind === "http") {
    return d.tools
      .filter((t) => t.name.trim())
      .map((t) => ({
        name: t.name,
        description: t.description,
        binding: "op",
        op: t.op.trim() || t.name.trim(),
        request: { method: t.method || "GET", path: t.path, query: {}, body: null },
      }));
  }
  return d.tools
    .filter((t) => t.name.trim())
    .map((t) => ({
      name: t.name,
      description: t.description,
      binding: "exec",
      cmd: t.cmd,
      args: t.args.split(/\s+/).filter(Boolean),
    }));
}

function draftService(d: Draft): Record<string, unknown> {
  if (d.kind === "mcp") {
    return { kind: "mcp", url: d.url, token_env: d.token_env || null, token: d.token || null };
  }
  if (d.kind === "http") {
    return {
      kind: "http",
      base_url: d.base_url,
      auth: d.auth === "none" ? "none" : "bearer",
      token_env: d.token_env || null,
      token: d.token || null,
      health_path: d.health_path || null,
    };
  }
  return { kind: "exec" };
}

function wireConnectForm(): void {
  const d = draft;
  if (!d) return;
  const touch = (): void => {
    connDirty = true;
  };
  for (const el of Array.from(
    document.querySelectorAll<HTMLElement>("#connect-form input, #connect-form select"),
  )) {
    el.addEventListener("input", touch);
  }

  $("#c-kind-change")?.addEventListener("click", () => {
    // Back to the question that opened this, rather than back to the screen: ending the step
    // first is what lets the chooser take the surface, and the queue hands it over.
    const was = draft?.kind;
    connDirty = false;
    endStep();
    void chooseKind(was);
  });

  $("#c-cancel")?.addEventListener("click", () => {
    connDirty = false;
    endStep();
  });

  $("#c-add-tool")?.addEventListener("click", () => {
    readDraft(d);
    d.tools.push(blankTool());
    connDirty = false;
    redrawStep();
  });

  for (const b of Array.from(document.querySelectorAll<HTMLButtonElement>(".c-drop"))) {
    b.addEventListener("click", () => {
      readDraft(d);
      d.tools.splice(Number(b.dataset.i), 1);
      if (d.tools.length === 0) d.tools.push(blankTool());
      connDirty = false;
      redrawStep();
    });
  }

  $("#c-discover")?.addEventListener("click", async () => {
    readDraft(d);
    d.busy = true;
    d.error = null;
    connDirty = false;
    redrawStep();
    try {
      const found = await invoke<{ tools: { name: string; description: string; input_schema: unknown }[] }>(
        "discover_tools",
        { url: d.url, token: d.token || null, tokenEnv: d.token_env || null },
      );
      d.discovered = found.tools.map((t) => ({
        ...blankTool(),
        chosen: true,
        name: t.name,
        description: t.description,
        input_schema: t.input_schema ?? null,
      }));
    } catch (e) {
      d.discovered = null;
      d.error = String(e);
    }
    d.busy = false;
    connDirty = false;
    // The answer lands below the fold on a form this long, and it is the whole reason the
    // button was pressed.
    pendingReveal = "#c-picked";
    redrawStep();
  });

  $("#c-save")?.addEventListener("click", async () => {
    readDraft(d);
    const tools = draftTools(d);
    let result: Connected;
    try {
      result = await invoke<Connected>("add_connection", {
        connection: {
          name: d.name,
          description: d.description,
          ...draftService(d),
          tools,
        },
        replace: d.replace,
        onFirstCall: d.on_first_call,
      });
    } catch (e) {
      d.error = String(e);
      connDirty = false;
      redrawStep();
      return;
    }

    connDirty = false;
    endStep();
    const env = result.missing_env.length
      ? `\n\nStill to set in the environment: ${result.missing_env.join(", ")}`
      : "";
    const asked = result.asked_for.length
      ? `\n\nThese clients will ask you before their first call: ${result.asked_for.join(", ")}`
      : "";
    const restart = await ask(
      `Added to ${result.config_path}.\n\n` +
        `The gateway is still serving what it started with. Restart now to apply?\n\n` +
        `${RESTART_WARNS}${env}${asked}`,
    );
    if (restart) {
      await invoke("restart_app");
    } else {
      await refresh();
    }
  });
}

// ---- Importing a pack ------------------------------------------------------
// A pack is upstreams, tools and identity seeds in one file. Nothing is written until the
// operator has seen what it would change, because a pack can come from someone else.

// The pack under consideration, and one chosen path per missing file. Reset on every pick, so
// a stale choice can never be applied to a different pack.
let packPath: string | null = null;
let packPlan: PackPlan | null = null;
let packChoices: string[] = [];
/// Consent to run this pack's scripts, and — separately — to run the ones the read rated
/// danger. Two questions, because they are two decisions: one about the author, one about the
/// code. Reset with every pack, so a consent never carries over to the next file.
let allowScripts = false;
let allowDangerousScripts = false;

function appliedList(a: Applied): string {
  const rows: [string, string[]][] = [
    ["Downstream services", a.upstreams],
    ["Scripts", a.scripts],
    ["Tools", a.tools],
    ["Identity seeds", a.identities],
    ["Replaced", a.replaced],
  ];
  const shown = rows.filter(([, v]) => v.length > 0);
  if (shown.length === 0) return `<div class="meta">Nothing — everything in it is already here.</div>`;
  return `<table><tbody>${shown
    .map(
      ([label, v]) =>
        `<tr><td class="meta">${label}</td><td>${v
          .map((x) => `<code>${esc(x)}</code>`)
          .join(", ")}</td></tr>`,
    )
    .join("")}</tbody></table>`;
}

/// The pack panel only once a file has been chosen — the button that chooses one now lives
/// alongside "Add a connection", so the two ways in sit together instead of one owning a card.
// ---- scripts ------------------------------------------------------------------------
//
// A script is the operator's own code, run by an allowlisted interpreter and never a shell.
// The screen has one job beyond editing: make provenance and the static read impossible to
// miss, because a script you wrote and a script that arrived in a stranger's pack deserve
// very different amounts of attention and look otherwise identical in a list.

let scriptDraft: {
  name: string;
  original: string | null;
  interpreter: string;
  description: string;
  body: string;
  /// Reached from "add a downstream", where a saved file on its own is not what was asked for:
  /// saving continues straight into naming the tool that runs it.
  thenExpose: boolean;
} | null = null;
let scriptReview: ScriptReview | null = null;
let scriptDirty = false;
let interpreterList: InterpreterView[] = [];

const SEVERITY_LABEL: Record<Severity, string> = {
  danger: "Danger",
  warn: "Warning",
  note: "Note",
};

/// The starter each interpreter gets, so a new script is a working program rather than a blank
/// page. Each reads argv and stdin and prints JSON, which is the contract a tool expects.
const SCRIPT_STARTER: Record<string, string> = {
  python3: `import sys, json

# Arguments arrive in argv, long content on stdin. Never build a command line from either.
args = sys.argv[1:]
body = sys.stdin.read()

print(json.dumps({"ok": True, "got": args, "bytes": len(body)}))
`,
  node: `const args = process.argv.slice(2);
let body = "";
process.stdin.on("data", (c) => (body += c));
process.stdin.on("end", () => {
  console.log(JSON.stringify({ ok: true, got: args, bytes: body.length }));
});
`,
  deno: `// Deno runs with no filesystem, network or environment access unless granted.
const args = Deno.args;
const body = new TextDecoder().decode(await new Response(Deno.stdin.readable).arrayBuffer());

console.log(JSON.stringify({ ok: true, got: args, bytes: body.length }));
`,
};

function findingsHtml(findings: Finding[]): string {
  if (findings.length === 0) {
    return `<div class="meta">Nothing flagged. Still worth reading — a scan is a reading aid, not a verdict.</div>`;
  }
  return `<table class="findings"><tbody>${findings
    .map(
      (f) => `<tr>
        <td><span class="sev sev-${f.severity}">${SEVERITY_LABEL[f.severity]}</span></td>
        <td class="meta">line ${f.line}</td>
        <td><code>${esc(f.excerpt)}</code><div class="meta">${esc(f.why)}</div></td>
      </tr>`,
    )
    .join("")}</tbody></table>`;
}

function worstOf(findings: Finding[]): Severity | null {
  if (findings.some((f) => f.severity === "danger")) return "danger";
  if (findings.some((f) => f.severity === "warn")) return "warn";
  return findings.length ? "note" : null;
}

/// A script whose file no longer matches what was registered.
///
/// Rendered above everything else in its row, including its tools, because it stops the
/// gateway starting: what a caller could do with it is not the question yet.
function scriptProblemHtml(sc: ScriptView): string {
  if (!sc.problem) return "";
  return `<div class="notice error">
    <strong>This file no longer matches what was registered.</strong>
    <div class="meta">${esc(sc.problem)}</div>
    <div class="meta">
      The gateway will not start until it agrees again. If you edited it outside the app, open
      it here and save; if you did not, do not run it.
    </div>
  </div>`;
}

/// The file behind a script's row: where it came from, what the static read found, and the
/// code itself.
///
/// Below the tools rather than above them, so every row on this screen opens with the same
/// thing — what a client can call. The code is what makes this row different from an upstream,
/// not what the row is for.
function scriptFileHtml(sc: ScriptView): string {
  return `<h4>The script</h4>
    <table class="kv"><tbody>
      ${sc.description ? `<tr><td class="meta">What it does</td><td>${esc(sc.description)}</td></tr>` : ""}
      <tr><td class="meta">Interpreter</td><td><code>${esc(sc.interpreter)}</code>${
        sc.sandboxed ? ` <span class="meta">sandboxed by default</span>` : ""
      }</td></tr>
      <tr><td class="meta">Where it came from</td><td>${esc(sc.origin)}</td></tr>
      <tr><td class="meta">Digest</td><td><code>${esc(sc.sha256.slice(0, 16))}…</code></td></tr>
    </tbody></table>
    <h4>What the read found</h4>
    ${findingsHtml(sc.findings)}
    <pre class="script-body">${esc(sc.body)}</pre>
    <div class="row">
      <button class="ghost script-edit" data-name="${esc(sc.name)}">Edit…</button>
      <button class="ghost script-expose" data-name="${esc(sc.name)}">Expose as a tool…</button>
      <button class="danger script-delete" data-name="${esc(sc.name)}">Delete the script</button>
    </div>`;
}

function scriptBody(): string {
  const d = scriptDraft!;
  const options = interpreterList
    .map(
      (i) =>
        `<option value="${esc(i.id)}"${i.id === d.interpreter ? " selected" : ""}>${esc(i.id)}${
          i.sandboxed ? " \u2014 sandboxed by default" : ""
        }</option>`,
    )
    .join("");

  // No heading: the modal hosting this step has one.
  return `<div id="script-editor">
    ${
      d.thenExpose
        ? `<div class="meta"><strong>Step 1 of 2.</strong> Write it here; next you name the
             tool that runs it, which is what a client calls.</div>`
        : ""
    }
    <div class="meta">
      Caller input reaches this script through its arguments and standard input, and nowhere
      else \u2014 nothing here templates the program text, so an f-string or a template literal
      is just code. Read the argument; don't build a command line from it.
    </div>

    <table class="kv"><tbody>
      <tr>
        <td class="meta">Name</td>
        <td><input id="sd-name" value="${esc(d.name)}" placeholder="vault-write"${
          d.original ? " disabled" : ""
        } />
        <div class="meta">a\u2013z, digits, <code>-</code> and <code>_</code>. Becomes the filename under <code>scripts/</code>.</div></td>
      </tr>
      <tr>
        <td class="meta">Interpreter</td>
        <td><select id="sd-interp">${options}</select></td>
      </tr>
      <tr>
        <td class="meta">What it does</td>
        <td><input id="sd-desc" value="${esc(d.description)}" placeholder="Append a block under a heading" /></td>
      </tr>
    </tbody></table>

    <h4>Program</h4>
    <textarea id="sd-body" class="script-edit-area" spellcheck="false">${esc(d.body)}</textarea>

    <h4>What the read finds</h4>
    <div id="sd-review">${
      scriptReview
        ? findingsHtml(scriptReview.findings)
        : `<div class="meta">Stop typing for a moment and this fills in.</div>`
    }</div>
    <div class="meta">
      This is advice, not a gate: you wrote it. The same read is a gate for a script arriving in
      somebody else's pack.
    </div>

    <div class="modal-foot">
      <button id="sd-cancel" class="ghost">Cancel</button>
      <button id="sd-save" class="primary">${d.thenExpose ? "Save and name the tool…" : "Save"}</button>
    </div>
  </div>`;
}

/// Start a new script. Reached from the Kind dropdown and from the list's own button, so it
/// lives in one place rather than being written twice and drifting.
async function openScriptEditor(o?: { thenExpose?: boolean }): Promise<void> {
  if (interpreterList.length === 0) {
    interpreterList = await invoke<InterpreterView[]>("interpreters");
  }
  const interp = interpreterList[0]?.id ?? "python3";
  scriptDraft = {
    name: "",
    original: null,
    interpreter: interp,
    description: "",
    body: SCRIPT_STARTER[interp] ?? "",
    thenExpose: o?.thenExpose ?? false,
  };
  scriptReview = null;
  scriptDirty = false;
  await scriptStep();
}

/// The editor, on the surface the flow is already using.
///
/// A wide step rather than a wide dialog: this one holds a program, and a code box in a
/// question-sized box is a code box nobody can read.
async function scriptStep(): Promise<void> {
  const d = scriptDraft;
  if (!d) return;
  const title = d.original
    ? `Edit ${d.original}`
    : d.thenExpose
      ? "Add a downstream · a script you write"
      : "Write a script";
  await stepModal(title, "xl", scriptBody, () => wireScriptEditor());
  scriptDraft = null;
  scriptReview = null;
  scriptDirty = false;
  redrawActions();
}

/// The buttons inside an expanded script's row. Opening and closing the row is not here any
/// more: a script is a row in the one downstream list now, and that list toggles its own rows.
function wireScripts(list: ScriptView[]): void {
  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".script-edit"))) {
    b.addEventListener("click", async () => {
      const sc = list.find((x) => x.name === b.dataset.name);
      if (!sc) return;
      if (interpreterList.length === 0) {
        interpreterList = await invoke<InterpreterView[]>("interpreters");
      }
      scriptDraft = {
        name: sc.name,
        original: sc.name,
        interpreter: sc.interpreter,
        description: sc.description,
        body: sc.body,
        // Editing an existing script is not the add-a-downstream flow: it may already back
        // several tools, and forcing another one on every save would be wrong.
        thenExpose: false,
      };
      scriptReview = null;
      scriptDirty = false;
      await scriptStep();
    });
  }

  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".script-delete"))) {
    b.addEventListener("click", async () => {
      const name = b.dataset.name!;
      // What runs it is already known here, so the question is asked once with the answer in
      // it. Asking first and refusing afterwards made a script that backs anything a dead end:
      // you were told to go and delete some tools, with no way through from where you stood.
      const used = list.find((x) => x.name === name)?.used_by ?? [];
      const question = used.length
        ? `Delete ${name}, and the ${used.length === 1 ? "tool" : `${used.length} tools`} that ` +
          `run it?\n\n${used.join(", ")}\n\n` +
          `The file goes from disk, those tools stop being offered to any client, and their ` +
          `standing allow and deny rules go with them.`
        : `Delete ${name}? Its file is removed from disk. No tool runs it.`;
      if (!(await ask(question))) return;
      try {
        await invoke("delete_script", { name, withTools: used.length > 0 });
      } catch (e) {
        void say(String(e));
        return;
      }
      expanded.delete(scriptKey(name));
      scriptsAreStale();
      void refresh();
    });
  }

  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".script-expose"))) {
    b.addEventListener("click", () => void exposeScript(b.dataset.name!));
  }
}

/// Turn a script into a tool an upstream client can call.
///
/// Still its own step, because one script can back several tools with different arguments and
/// policy attaches to the tool a caller names rather than to the file. It is reached from the
/// script list, and reached automatically as step two of adding a script as a downstream.
///
/// Returns whether a tool was actually added, so the caller can say what happened if it was not.
/// One argument the tool takes. The same shape the core reads from `[[tool.argument]]`.
interface ToolArgument {
  name: string;
  description: string;
  required: boolean;
}

/// A tool being defined over a script.
///
/// Everything a tool is, in one place: its name, what it does, and what a caller may pass.
/// There used to be a comma-separated argv template here instead — `append,--uid,{uid}` — and
/// separately a JSON Schema that nobody filled in, so a tool would advertise nothing and run
/// on placeholders the operator had to keep in their head. Now the arguments are declared once
/// and the command line is shown back.
let exposeDraft: {
  script: string;
  tool: string;
  description: string;
  args: ToolArgument[];
  /// Fixed words the script expects before its options — a subcommand, usually.
  lead: string;
  /// The argument whose value goes in on standard input rather than in the command line.
  /// Empty for none.
  stdin: string;
} | null = null;

/// The command line the gateway will run, as it will run it.
///
/// The whole point of showing it: a tool is a name and some arguments, and the step from that
/// to "what actually happens" was the part people were holding in their heads.
function argvPreview(d: { script: string; args: ToolArgument[]; lead: string; stdin: string }): string {
  const lead = d.lead.trim().split(/\s+/).filter(Boolean);
  const flags = d.args
    .filter((a) => a.name.trim() && a.name !== d.stdin)
    .flatMap((a) => [`--${a.name.trim()}`, `<${a.name.trim()}>`]);
  return [`scripts/${d.script}`, ...lead, ...flags].join(" ");
}

function exposeBody(): string {
  const d = exposeDraft!;
  const rows = d.args
    .map(
      (a, i) => `<tr>
        <td><input class="ta-name" data-i="${i}" value="${esc(a.name)}" placeholder="query" /></td>
        <td><input class="ta-desc" data-i="${i}" value="${esc(a.description)}"
                   placeholder="what a caller should pass, and when" /></td>
        <td><label class="ta-req"><input type="checkbox" class="ta-required" data-i="${i}"${
          a.required ? " checked" : ""
        } /> required</label></td>
        <td><button class="ghost ta-drop" data-i="${i}" aria-label="Remove ${esc(a.name || "argument")}">Remove</button></td>
      </tr>`,
    )
    .join("");

  const stdinOptions = [`<option value=""${d.stdin === "" ? " selected" : ""}>nothing</option>`]
    .concat(
      d.args
        .filter((a) => a.name.trim())
        .map(
          (a) =>
            `<option value="${esc(a.name)}"${a.name === d.stdin ? " selected" : ""}>${esc(a.name)}</option>`,
        ),
    )
    .join("");

  return `<div class="meta">
      A tool is what a client sees: a name, a sentence, and the arguments it may pass. The
      script is what runs. Declare the arguments here and the gateway builds the command line,
      the schema and the description from them — there is nothing to keep in step by hand.
    </div>

    <table class="kv"><tbody>
      <tr><td class="meta">Tool name</td><td>
        <input id="ex-tool" value="${esc(d.tool)}" placeholder="brain_search" />
        <div class="meta">What a client calls. Policy attaches to this, not to the script.</div>
      </td></tr>
      <tr><td class="meta">What it does</td><td>
        <input id="ex-desc" value="${esc(d.description)}"
               placeholder="Find notes in the vault containing a phrase." />
        <div class="meta">One line. A caller reads this to decide whether to call it at all.</div>
      </td></tr>
    </tbody></table>

    <h4>Arguments</h4>
    ${
      d.args.length
        ? `<table class="args">
             <thead><tr><th>Name</th><th>Description</th><th></th><th></th></tr></thead>
             <tbody>${rows}</tbody>
           </table>`
        : `<div class="meta">None yet. A tool with no arguments is fine — it just takes nothing.</div>`
    }
    <div class="row">
      <button id="ex-add" class="ghost">Add an argument</button>
    </div>

    <h4>What will run</h4>
    <pre class="script-body">${esc(argvPreview(d))}</pre>
    <div class="meta">
      Each argument is passed as <code>--name value</code>, one argv element each and never
      through a shell. An optional one that a caller leaves out is dropped, flag and all.
    </div>

    <table class="kv"><tbody>
      <tr><td class="meta">Send on stdin</td><td>
        <select id="ex-stdin">${stdinOptions}</select>
        <div class="meta">
          Long content belongs here rather than on the command line. The argument you pick is
          piped in instead of being passed as a flag.
        </div>
      </td></tr>
      <tr><td class="meta">Before the options</td><td>
        <input id="ex-lead" value="${esc(d.lead)}" placeholder="search" />
        <div class="meta">
          Fixed words your script expects first, space separated — a subcommand, usually.
          Leave blank if it has none.
        </div>
      </td></tr>
    </tbody></table>

    <div class="row modal-foot">
      <button id="ex-save" class="primary">Add the tool</button>
      <button id="ex-cancel" class="ghost">Cancel</button>
    </div>`;
}

function wireExpose(): void {
  const d = exposeDraft!;
  const bind = (sel: string, set: (v: string) => void): void => {
    const el = $(sel) as HTMLInputElement | HTMLSelectElement | null;
    el?.addEventListener("input", () => set(el.value));
    el?.addEventListener("change", () => set(el.value));
  };
  bind("#ex-tool", (v) => (d.tool = v));
  bind("#ex-desc", (v) => (d.description = v));
  bind("#ex-lead", (v) => {
    d.lead = v;
    paintPreview();
  });
  bind("#ex-stdin", (v) => {
    d.stdin = v;
    paintPreview();
  });

  for (const el of Array.from(document.querySelectorAll<HTMLInputElement>(".ta-name"))) {
    el.addEventListener("input", () => {
      d.args[Number(el.dataset.i)].name = el.value;
      // Both in place. Nothing here redraws the step: this fires on a keystroke, and on the
      // blur that follows clicking into the next field — a rebuild there detaches the element
      // the pointer is already heading for, and what gets typed next lands on nothing.
      paintStdinOptions();
      paintPreview();
    });
  }
  for (const el of Array.from(document.querySelectorAll<HTMLInputElement>(".ta-desc"))) {
    el.addEventListener("input", () => (d.args[Number(el.dataset.i)].description = el.value));
  }
  for (const el of Array.from(document.querySelectorAll<HTMLInputElement>(".ta-required"))) {
    el.addEventListener("change", () => (d.args[Number(el.dataset.i)].required = el.checked));
  }
  for (const el of Array.from(document.querySelectorAll<HTMLElement>(".ta-drop"))) {
    el.addEventListener("click", () => {
      const gone = d.args.splice(Number(el.dataset.i), 1)[0];
      if (gone && d.stdin === gone.name) d.stdin = "";
      redrawStep();
    });
  }

  $("#ex-add")?.addEventListener("click", () => {
    d.args.push({ name: "", description: "", required: true });
    redrawStep();
    // Land on the field that just appeared, not on the button that made it.
    const fields = Array.from(document.querySelectorAll<HTMLInputElement>(".ta-name"));
    fields[fields.length - 1]?.focus();
  });

  $("#ex-cancel")?.addEventListener("click", () => endStep());
  $("#ex-save")?.addEventListener("click", () => void saveExposed());
}

/// Repaint only the command line. Redrawing the whole step on every keystroke would take the
/// cursor out of the field being typed in.
function paintPreview(): void {
  const pre = document.querySelector<HTMLElement>(".modal-step pre.script-body");
  if (pre && exposeDraft) pre.textContent = argvPreview(exposeDraft);
}

/// Keep the "send on stdin" list matching the arguments that exist, in place.
///
/// Renaming an argument can pull the selected one out from under the selection, so that is
/// checked here rather than discovered at save time.
function paintStdinOptions(): void {
  const sel = $("#ex-stdin") as HTMLSelectElement | null;
  const d = exposeDraft;
  if (!sel || !d) return;
  const named = d.args.map((a) => a.name.trim()).filter(Boolean);
  const want = [`<option value="">nothing</option>`]
    .concat(named.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`))
    .join("");
  if (sel.innerHTML === want) return;
  if (!named.includes(d.stdin)) d.stdin = "";
  // The <select> holds the state a paint() memo would, and the return above is the guard, so
  // this is diffed against what is there and cannot rewrite itself on a timer.
  sel.innerHTML = want;
  sel.value = d.stdin;
}

async function saveExposed(): Promise<boolean> {
  const d = exposeDraft!;
  const tool = d.tool.trim();
  if (!tool) {
    await say("A tool needs a name — that is what a client calls and what policy attaches to.");
    return false;
  }
  const args = d.args
    .map((a) => ({ ...a, name: a.name.trim(), description: a.description.trim() }))
    .filter((a) => a.name);
  const names = new Set<string>();
  for (const a of args) {
    if (names.has(a.name)) {
      await say(`Two arguments are both called ${a.name}. A caller could only mean one of them.`);
      return false;
    }
    names.add(a.name);
  }

  try {
    const result = await invoke<ApplyResult>("add_script_tool", {
      tool,
      script: d.script,
      description: d.description,
      args: d.lead.trim().split(/\s+/).filter(Boolean),
      // An argument named here is piped in rather than passed as a flag; the core reads the
      // placeholder and leaves it off the command line.
      stdin: d.stdin ? `{${d.stdin}}` : null,
      arguments: args,
      onFirstCall: "ask" as Decision,
    });
    endStep();
    if (
      await ask(
        `Added ${tool} to ${result.config_path}.\n\n` +
          `The gateway is still serving the configuration it started with. Restart now to apply?\n\n${RESTART_WARNS}`,
      )
    ) {
      await invoke("restart_app");
    }
  } catch (e) {
    await say(String(e));
    return false;
  }
  void refresh();
  return true;
}

/// Turn a script into a tool an upstream client can call.
///
/// Still its own step, because one script can back several tools with different arguments and
/// policy attaches to the tool a caller names rather than to the file.
async function exposeScript(script: string, description?: string): Promise<boolean> {
  exposeDraft = {
    script,
    tool: script.replace(/-/g, "_"),
    description: description ?? "",
    args: [],
    lead: "",
    stdin: "",
  };
  const before = lastSnapshot?.tools.length ?? 0;
  await stepModal(`Expose ${script} as a tool`, "xl", exposeBody, () => wireExpose());
  exposeDraft = null;
  // Whether a tool was actually added, so the caller can say what happened if it was not.
  return (lastSnapshot?.tools.length ?? 0) > before;
}

let reviewTimer: number | undefined;

function wireScriptEditor(): void {
  const d = scriptDraft!;
  const name = $("#sd-name") as HTMLInputElement | null;
  const interp = $("#sd-interp") as HTMLSelectElement | null;
  const desc = $("#sd-desc") as HTMLInputElement | null;
  const body = $("#sd-body") as HTMLTextAreaElement | null;

  name?.addEventListener("input", () => {
    d.name = name.value;
    scriptDirty = true;
  });
  desc?.addEventListener("input", () => {
    d.description = desc.value;
    scriptDirty = true;
  });
  interp?.addEventListener("change", () => {
    const was = d.interpreter;
    d.interpreter = interp.value;
    scriptDirty = true;
    // Only swap the starter if the body is still the previous starter untouched — otherwise
    // changing the dropdown would throw away what somebody wrote.
    if (d.body.trim() === (SCRIPT_STARTER[was] ?? "").trim()) {
      d.body = SCRIPT_STARTER[d.interpreter] ?? "";
      if (body) body.value = d.body;
    }
    redrawStep();
  });

  body?.addEventListener("input", () => {
    d.body = body.value;
    scriptDirty = true;
    // Re-read on a pause rather than a keystroke: the scan is cheap, but repainting the
    // findings under a moving cursor is not something anybody can read.
    window.clearTimeout(reviewTimer);
    reviewTimer = window.setTimeout(async () => {
      try {
        scriptReview = await invoke<ScriptReview>("review_script", {
          name: d.name || "draft",
          interpreter: d.interpreter,
          body: d.body,
        });
      } catch {
        scriptReview = null;
        return;
      }
      const target = $("#sd-review");
      if (target) paint(target, findingsHtml(scriptReview.findings));
    }, 400);
  });

  $("#sd-cancel")?.addEventListener("click", () => {
    scriptDirty = false;
    endStep();
  });

  $("#sd-save")?.addEventListener("click", async () => {
    try {
      await invoke<ScriptView>("save_script", {
        name: d.name.trim(),
        interpreter: d.interpreter,
        description: d.description,
        body: d.body,
      });
    } catch (e) {
      void say(String(e));
      return;
    }
    const wasNew = d.original === null;
    const saved = d.name.trim();
    const describedAs = d.description;
    const thenExpose = d.thenExpose;
    scriptDirty = false;
    endStep();
    expanded.add(scriptKey(saved));
    // Its row is now one among however many downstreams there are, so say where it went rather
    // than leaving it to be found.
    pendingReveal = `.svc-head[data-key="${CSS.escape(scriptKey(saved))}"]`;
    scriptsAreStale();
    void refresh();

    // Step two, for the path that came in through "add a downstream". A file on disk that
    // nothing calls is not what was asked for, and leaving the operator to discover the
    // "Expose as a tool" button in a different card is how that used to end.
    if (thenExpose) {
      if (!(await exposeScript(saved, describedAs))) {
        await say(
          `${saved} is saved but nothing calls it yet.\n\n` +
            `Expose it as a tool whenever you like — it is in the list on this screen, ` +
            `under its own name.`,
          "Saved, not yet callable",
        );
      }
      return;
    }

    if (
      await ask(
        `Saved ${saved}.\n\n` +
          (wasNew
            ? `Nothing calls it yet — expose it as a tool from its row on this screen.\n\n`
            : ``) +
          `The gateway is still serving the configuration it started with. Restart now to apply?\n\n${RESTART_WARNS}`,
      )
    ) {
      await invoke("restart_app");
    }
  });
}

/// What a pack would do here, reviewed before any of it happens.
///
/// A modal rather than a panel under the button that opened it: this is a decision with a
/// beginning and an end — read what it would change, point its paths at this machine, consent
/// to its code, import or walk away — and a screen that keeps its other cards visible around
/// that invites you to wander off halfway and leave it half-answered.
function packBody(): string {
  const p = packPlan;
  if (!p) return "";
  const blocked = p.adds === null && p.replaces === null;

  return `
      <div class="meta">Nothing is written until you press Import.</div>

      <table><tbody>
        <tr><td class="meta">Pack</td><td><code>${esc(p.name)}</code>${
          p.version ? ` <span class="pill">v${esc(p.version)}</span>` : ""
        }</td></tr>
        ${p.description ? `<tr><td class="meta">What it is</td><td>${esc(p.description)}</td></tr>` : ""}
        <tr><td class="meta">File</td><td class="meta"><code>${esc(packPath)}</code></td></tr>
      </tbody></table>

      ${
        p.adds
          ? `<h3 style="margin-top:12px">This would add</h3>${appliedList(p.adds)}`
          : p.collision
            ? `<div class="notice warn">
                 <strong>A name in this pack already exists here.</strong>
                 <div class="meta">${esc(p.collision)}</div>
                 <div class="meta">
                   Importing with replace overwrites it. A pack quietly redefining a tool you
                   already approved is the "rug pull" this refusal exists to stop, so read the
                   list below before choosing it.
                 </div>
               </div>
               ${p.replaces ? `<h3 style="margin-top:12px">Replacing would change</h3>${appliedList(p.replaces)}` : ""}`
            : // Not a clash, so replace is not the remedy and is not offered. Anything this
              // screen can actually help with — a command that is not on this machine —
              // appears under "Files this pack expects" below, with a picker.
              `<div class="notice error">
                 <strong>This pack will not import as it stands.</strong>
                 <div class="meta">${esc(p.refusal ?? "")}</div>
                 ${
                   p.missing_files.length > 0
                     ? `<div class="meta">
                          Point the paths below at where they are on this machine and this
                          should clear.
                        </div>`
                     : ""
                 }
               </div>`
      }

      ${p.scripts.length > 0 ? packScriptsHtml(p) : ""}

      ${
        p.missing_files.length > 0
          ? `<h3 style="margin-top:12px">Files this pack expects</h3>
             <div class="meta">
               These paths are pinned in configuration and no caller can choose them, so they
               have to be set for this machine. Leave one unset and its tool imports but fails
               when called.
             </div>
             <table><tbody>${p.missing_files
               .map(
                 // Every row stays, answered or not. They used to disappear as they were
                 // set, which left no way back to one you wanted to change — and, because the
                 // answers are held by position, renumbered the rows under you mid-task.
                 (m, i) => `<tr>
                   <td class="meta">${esc(p.purposes[i] ?? m.tool)}</td>
                   <td class="meta"><code>${esc(m.declared)}</code> ${
                     packChoices[i] ? "was not here" : "is not here"
                   }</td>
                   <td>${
                     packChoices[i]
                       ? `<span class="dot green"></span> <code>${esc(packChoices[i])}</code>`
                       : `<span class="meta">not set</span>`
                   }</td>
                   <td class="tool-acts">${
                     // Only for a command. An argument or a working directory is somebody's
                     // own data file, which is not on any PATH and cannot be guessed at.
                     m.kind === "command"
                       ? `<button class="ghost pack-find" data-index="${i}">Find it</button>`
                       : ""
                   }<button class="ghost pack-file" data-index="${i}">${
                     packChoices[i] ? "Change…" : "Choose…"
                   }</button></td>
                 </tr>`,
               )
               .join("")}</tbody></table>`
          : ""
      }

      ${
        p.missing_env.length > 0
          ? `<div class="notice">
               <strong>Set these before the gateway can reach the upstream:</strong>
               <div class="meta">${p.missing_env.map((k) => `<code>${esc(k)}</code>`).join(" ")}</div>
               <div class="meta">
                 The pack names the variables; it does not carry their values. Put them where
                 whatever launches the app can see them.
               </div>
             </div>`
          : ""
      }

      <div class="row modal-foot">
        ${
          consentWithheld(p)
            ? `<span class="meta">Read the scripts and tick the boxes above to enable Import.</span>`
            : p.adds
              ? `<button id="pack-import" class="primary">Import</button>`
              : p.replaces
                ? `<button id="pack-replace" class="danger">Import, replacing what collides</button>`
                : ""
        }
        <button id="pack-cancel" class="ghost">Cancel</button>
        ${blocked ? `<span class="meta">Not importable yet — see above.</span>` : ""}
      </div>`;
}

/// True while this pack carries code the operator has not agreed to run.
///
/// The button is withheld rather than shown-and-refused: the Rust refuses either way, but a
/// disabled Import beside an unticked box says what to do, and a refusal after the click only
/// says you were wrong.
function consentWithheld(p: PackPlan): boolean {
  if (p.scripts.length === 0) return false;
  if (!allowScripts) return true;
  return p.dangerous.length > 0 && !allowDangerousScripts;
}

/// The review an operator reads before agreeing to run somebody else's code.
function packScriptsHtml(p: PackPlan): string {
  const dangerous = new Set(p.dangerous);
  return `
    <h3 style="margin-top:12px">Scripts this pack carries</h3>
    <div class="notice warn">
      <strong>This is somebody else's code, and importing it puts it on your machine.</strong>
      <div class="meta">
        A pack without scripts is pure data — importing it cannot run anything. This one is
        different, so it takes an explicit yes. Read each program below; the flags are a
        reading aid, not a verdict.
      </div>
    </div>
    ${p.scripts
      .map(
        (sc) => `<div class="card">
          <div class="row" style="margin-top:0">
            <code>${esc(sc.name)}</code>
            <span class="pill">${esc(sc.interpreter)}</span>
            ${sc.sandboxed ? `<span class="pill ok">sandboxed</span>` : ""}
            ${dangerous.has(sc.name) ? `<span class="sev sev-danger">Danger</span>` : ""}
            <span class="meta">${sc.lines} lines · ${sc.bytes} bytes</span>
            <span class="meta" style="margin-left:auto"><code>${esc(sc.sha256.slice(0, 16))}\u2026</code></span>
          </div>
          ${findingsHtml(sc.findings)}
        </div>`,
      )
      .join("")}
    <label class="check">
      <input type="checkbox" id="pack-allow-scripts"${allowScripts ? " checked" : ""} />
      I have read ${p.scripts.length === 1 ? "this script" : "these scripts"} and want ${
        p.scripts.length === 1 ? "it" : "them"
      } on this machine
    </label>
    ${
      p.dangerous.length > 0
        ? `<label class="check">
             <input type="checkbox" id="pack-allow-danger"${allowDangerousScripts ? " checked" : ""} />
             I accept that ${p.dangerous.map((d) => `<code>${esc(d)}</code>`).join(", ")}
             ${p.dangerous.length === 1 ? "starts other processes or turns data into code" : "start other processes or turn data into code"} at runtime
           </label>`
        : ""
    }`;
}

/// Choose a pack file, then review it in a modal of its own.
async function importPack(): Promise<void> {
  const chosen = await invoke<string | null>("choose_pack");
  if (!chosen) return;
  try {
    // A fresh pack is a fresh decision: consent never carries over from the last file.
    allowScripts = false;
    allowDangerousScripts = false;
    scriptsAreStale();
    packPlan = await invoke<PackPlan>("inspect_pack", { path: chosen, resolutions: null });
    packPath = chosen;
    packChoices = packPlan.missing_files.map(() => "");
  } catch (e) {
    void say(String(e));
    return;
  }
  await stepModal(`Import ${packPlan.name}`, "xl", packBody, () => wirePack());
  packPath = null;
  packPlan = null;
  packChoices = [];
  allowScripts = false;
  allowDangerousScripts = false;
  redrawActions();
}

/// Ask what importing would do now, with the paths chosen so far applied.
///
/// Rather than repainting from the answer given before any of them were: a pack refused
/// because it named a command this machine does not have stayed refused after the command was
/// found, under a notice promising that pointing at it would clear the refusal.
async function reinspectPack(): Promise<void> {
  if (!packPath) return;
  try {
    packPlan = await invoke<PackPlan>("inspect_pack", {
      path: packPath,
      resolutions: packChoices,
    });
  } catch (e) {
    void say(String(e));
  }
  redrawStep();
}

function wirePack(): void {
  const reinspect = reinspectPack;

  document.querySelectorAll<HTMLButtonElement>(".pack-find").forEach((b) => {
    b.addEventListener("click", async () => {
      const i = Number(b.dataset.index);
      const declared = packPlan?.missing_files[i]?.declared ?? "";
      const found = await invoke<string[]>("find_command", { name: declared });
      if (found.length === 0) {
        await say(
          `Nothing called ${declared.split("/").pop()} in any of the usual places.\n\n` +
            `Run \`which ${declared.split("/").pop()}\` in a terminal and use Choose… with ` +
            `what it prints. If that comes up empty too, it is not installed.`,
          "Not found",
        );
        return;
      }
      // One is an answer; several is a question. Which python3 a tool runs is not a decision
      // to make quietly on somebody's behalf.
      const chosen =
        found.length === 1
          ? found[0]
          : await choose(
              `Which one should ${packPlan?.missing_files[i]?.tool ?? "this tool"} run?`,
              found.map((f) => ({ value: f, label: f })),
              { body: [`Found ${found.length}. They may be different versions.`] },
            );
      if (!chosen) return;
      packChoices[i] = chosen;
      await reinspect();
    });
  });

  document.querySelectorAll<HTMLButtonElement>(".pack-file").forEach((b) => {
    b.addEventListener("click", async () => {
      const i = Number(b.dataset.index);
      const purpose = packPlan?.purposes[i] ?? "the file";
      const chosen = await invoke<string | null>("choose_file", { purpose });
      if (!chosen) return;
      packChoices[i] = chosen;
      await reinspect();
    });
  });

  $("#pack-cancel")?.addEventListener("click", () => endStep());

  for (const [id, set] of [
    ["#pack-allow-scripts", (v: boolean) => (allowScripts = v)],
    ["#pack-allow-danger", (v: boolean) => (allowDangerousScripts = v)],
  ] as const) {
    $(id)?.addEventListener("change", (e) => {
      set((e.target as HTMLInputElement).checked);
      redrawStep();
    });
  }

  for (const [id, replace] of [
    ["#pack-import", false],
    ["#pack-replace", true],
  ] as const) {
    $(id)?.addEventListener("click", async () => {
      if (!packPath) return;
      let result: ApplyResult;
      try {
        result = await invoke<ApplyResult>("apply_pack", {
          path: packPath,
          replace,
          resolutions: packChoices,
          allowScripts,
          allowDangerousScripts,
        });
      } catch (e) {
        void say(String(e));
        return;
      }
      endStep();

      const env = result.missing_env.length
        ? `\n\nStill to set: ${result.missing_env.join(", ")}`
        : "";
      const restart = await ask(
        `Imported into ${result.config_path}.\n\n` +
          `The gateway is still serving the configuration it started with. ` +
          `Restart now to apply?\n\n${RESTART_WARNS}${env}`,
      );
      if (restart) {
        await invoke("restart_app");
      } else {
        await refresh();
      }
    });
  }
}

// ---- Clients (rendered inside Upstream) -------------------------------------
// One row per caller, folded away. A client's credentials and its permissions were on two
// screens, and both are per-client: what it may call, and what it presents to prove it is
// itself. Splitting them meant answering "what can Message Desk do?" in two places, and
// listing every (identity, tool) pair flat meant a page that grew with the product.

/// Clients the operator has opened. Outside the DOM so a background read cannot close them.
const expandedClients = new Set<string>();
/// Whether the issue-a-token form is showing.
let issuingToken = false;

interface Client {
  identity: string;
  rules: IdentityRule[];
  tokens: TokenInfo[];
}

function clientsOf(rules: IdentityRule[], access: Access): Client[] {
  const by = new Map<string, Client>();
  const of = (identity: string): Client => {
    let c = by.get(identity);
    if (!c) by.set(identity, (c = { identity, rules: [], tokens: [] }));
    return c;
  };
  // A client can appear through either half: rules seeded by a pack with no token yet, or a
  // token issued before anything was granted to it.
  for (const r of rules) of(r.identity).rules.push(r);
  for (const t of access.tokens) of(t.identity).tokens.push(t);
  return [...by.values()]
    // A client with nothing but revoked tokens is not a client. It cannot authenticate and it
    // holds no permissions, so the row says only that something used to exist — which the
    // request log already says, with the detail this list does not have. Rules are the reason
    // to keep one: those still apply to anything that later authenticates as that name, so an
    // identity that kept its rules stays visible, revoked tokens and all.
    .filter((c) => c.rules.length > 0 || c.tokens.some((t) => !t.revoked_at))
    .sort((a, b) => a.identity.localeCompare(b.identity));
}

/// One line saying what this client can do and what it holds, so the row is worth reading
/// without opening it.
function clientSummary(c: Client, owner: string): string {
  const live = c.tokens.filter((t) => !t.revoked_at).length;
  const allowed = c.rules.filter((r) => r.decision === "allow");
  const wildcard = allowed.some((r) => r.tool === "*");

  const can = wildcard
    ? `<span class="pill ok">Every tool</span>`
    : allowed.length
      ? `<span class="pill ok">${allowed.length} tool${allowed.length === 1 ? "" : "s"}</span>`
      : `<span class="pill">No tools yet</span>`;

  const holds =
    c.identity === owner
      ? `<span class="meta">Holds the super token</span>`
      : live
        ? `<span class="meta">${plural(live, "token", "tokens")}</span>`
        : c.tokens.length
          ? `<span class="pill bad" title="Every token for this name is revoked. Nothing can present these rules — until something else authenticates as the same name.">No working token</span>`
          : `<span class="meta">No token of its own</span>`;

  return `${can} ${holds}`;
}

/// What a rule says, which is not what became of a call: a rule that asks is not waiting.
const RULE_SAYS: Record<string, string> = { allow: "Yes", deny: "Never", ask: "Asks you" };

function clientCard(c: Client, snap: Snapshot, owner: string): string {
  const open = expandedClients.has(c.identity);
  const toolOptions = ['<option value="*">Every tool</option>']
    .concat(snap.tools.map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`))
    .join("");

  const rules = c.rules.length
    ? `<table class="fit" role="table">
         <thead><tr role="row"><th role="columnheader">Tool</th><th role="columnheader">May it call it?</th><th role="columnheader">Changed</th><th role="columnheader"></th></tr></thead>
         <tbody>${c.rules
           .map(
             (r) => `<tr role="row">
               <td role="cell">${r.tool === "*" ? "Every tool" : `<code>${brk(r.tool)}</code>`}</td>
               <td role="cell">${pill(r.decision, RULE_SAYS[r.decision])}</td>
               <td role="cell" class="meta">${ago(r.updated_at)}</td>
               <td role="cell"><button class="danger ghost cl-forget" data-identity="${esc(r.identity)}" data-tool="${esc(r.tool)}">Remove</button></td>
             </tr>`,
           )
           .join("")}</tbody>
       </table>`
    : `<div class="meta">No rules. Its first call waits here for your decision.</div>`;

  const tokens = c.tokens.length
    ? `<table class="fit" role="table">
         <thead><tr role="row"><th role="columnheader">Token</th><th role="columnheader">Last used</th><th role="columnheader"></th><th role="columnheader"></th></tr></thead>
         <tbody>${c.tokens.map(tokenRow).join("")}</tbody>
       </table>`
    : "";

  return `<div class="card">
    <div class="row svc-head" data-client="${esc(c.identity)}" role="button" tabindex="0"
         aria-expanded="${open}">
      ${TWIST}
      <span class="svc-name"><code>${brk(c.identity)}</code></span>
      <span class="svc-facts">${clientSummary(c, owner)}</span>
    </div>
    <div class="${open ? "" : "hidden"}">
      ${tokens ? `<h3>Tokens</h3>${tokens}` : ""}
      <h3${tokens ? ` class="sub"` : ""}>Tools it may call</h3>
      <div class="row">
        <select class="cl-tool" aria-label="Tool" data-identity="${esc(c.identity)}">${toolOptions}</select>
        <select class="cl-decision" aria-label="May it call it?" data-identity="${esc(c.identity)}">
          <option value="allow">Yes</option>
          <option value="deny">Never</option>
          <option value="ask">Ask me each time</option>
        </select>
        <button class="ghost cl-add" data-identity="${esc(c.identity)}">Add rule</button>
        <button class="ghost cl-bundle" data-identity="${esc(c.identity)}">Claude Desktop bundle\u2026</button>
      </div>
      <div class="meta">
        A rule for one tool beats the rule for every tool. With no rule at all, a call waits for you.
      </div>
      ${rules}
    </div>
  </div>`;
}

/// The gateway's own address and owner credential. Three rows, and nothing per-client, so it
/// sits above the list rather than pretending to be a client of itself.
function gatewayCard(a: Access): string {
  return `<div class="card">
    <h3>This gateway</h3>
    <table class="kv"><tbody>
      <tr><td class="meta">Address</td><td><code>${brk(a.endpoint)}</code></td></tr>
      <tr>
        <td class="meta">Super token</td>
        <td>
          <code class="secret">${revealSuper ? esc(a.super_token) : "•".repeat(24)}</code>
          <button id="reveal" class="ghost">${revealSuper ? "Hide" : "Reveal"}</button>
          <button id="copy-super" class="ghost">Copy</button>
        </td>
      </tr>
      <tr><td class="meta">Authenticates as</td><td><code>${esc(a.owner)}</code></td></tr>
    </tbody></table>
    <div class="meta">
      The super token can call every tool. Give a client its own instead, so you can see what
      it did and take it away without changing anything else.
    </div>
  </div>`;
}

/// The tools a token may call, grouped by where they come from.
///
/// A flat list of every tool is the wrong shape for the decision being made. What an operator
/// actually thinks is "this client gets my notes server", and a downstream with a dozen tools
/// turns that into a dozen ticks — every one an opportunity to miss one. So the service is the
/// unit, and the tools under it stay individually revocable, because "everything except
/// `delete_note`" is just as real a decision and there is no other way to express it.
function grantPickerHtml(snap: Snapshot): string {
  const groups = toolGroups(snap);
  if (groups.length === 0) {
    return `<div class="meta">No tools yet. Add a downstream first, then issue tokens for it.</div>`;
  }
  return groups
    .map((g) => {
      const open = expandedGrants.has(g.key);
      return `<div class="grant-group">
        <div class="grant-head">
          <label class="check group">
            <input type="checkbox" class="grant-all" data-group="${esc(g.key)}" />
            <span class="grow">
              <code>${brk(g.label)}</code>
              <span class="meta">${brk(g.sub)} · ${g.tools.length} tool${g.tools.length === 1 ? "" : "s"}</span>
            </span>
          </label>
          <button type="button" class="ghost grant-twist" data-group="${esc(g.key)}"
                  aria-expanded="${open}" title="${open ? "Hide" : "Show"} the tools under this">
            ${TWIST}
          </button>
        </div>
        <div class="grant-tools ${open ? "" : "hidden"}">${g.tools
          .map(
            (t) => `<label class="check sub">
              <input type="checkbox" class="grant" data-group="${esc(g.key)}" value="${esc(t.name)}" />
              <span class="grow">
                <code>${esc(t.name)}</code>
                <span class="meta">${esc(t.description)}</span>
              </span>
            </label>`,
          )
          .join("")}</div>
      </div>`;
    })
    .join("");
}

/// Services whose tools are showing. Starts empty: granting a whole downstream is the common
/// answer, and a list that opens with every tool of every service unrolled buries it.
const expandedGrants = new Set<string>();

/// Tools by the downstream they come from, labelled the way that downstream is labelled
/// everywhere else: by its name, with its address beside it.
function toolGroups(snap: Snapshot): { key: string; label: string; sub: string; tools: ToolInfo[] }[] {
  const byUpstream = new Map<string, ToolInfo[]>();
  const local: ToolInfo[] = [];
  for (const t of snap.tools) {
    if (t.upstream === null) local.push(t);
    else (byUpstream.get(t.upstream) ?? byUpstream.set(t.upstream, []).get(t.upstream)!).push(t);
  }
  // Keys become DOM attributes and are read back out to pair a group with its tools, so they
  // are prefixed rather than sentinelled. An upstream called `local` is a name somebody could
  // plausibly choose; a NUL byte is not something an attribute round-trips intact.
  const out = snap.upstreams
    .filter((u) => byUpstream.has(u.name))
    .map((u) => ({
      key: `up:${u.name}`,
      label: u.name,
      sub: `${u.kind} · ${u.target}`,
      tools: byUpstream.get(u.name)!,
    }));
  if (local.length) {
    // One group for both, and it says so. Everything here runs on this machine rather than
    // going out over the wire — a local command and a script the operator wrote are the same
    // thing from a grant's side — but labelling the group for only half of what is in it made
    // a script's tools look absent from a list they were in all along.
    out.push({
      key: "local",
      label: "Local commands & scripts",
      sub: "run on this machine",
      tools: local,
    });
  }
  return out;
}

/// Keep a group's own box in step with the tools under it.
///
/// Three states, not two: all, none, and the partly-ticked one in between. Without the
/// indeterminate state, unticking a single tool would leave the group reading as "none of
/// this", which is a lie about what the token can do.
function syncGrantGroup(key: string): void {
  const all = Array.from(document.querySelectorAll<HTMLInputElement>(`.grant[data-group="${CSS.escape(key)}"]`));
  const box = document.querySelector<HTMLInputElement>(`.grant-all[data-group="${CSS.escape(key)}"]`);
  if (!box) return;
  const on = all.filter((c) => c.checked).length;
  box.checked = on === all.length && all.length > 0;
  box.indeterminate = on > 0 && on < all.length;
}

function wireGrantPicker(): void {
  // Toggled in the DOM rather than by redrawing. A repaint would rebuild the checkboxes from
  // markup that does not know which are ticked — opening a service to remove one tool would
  // silently undo every choice made so far.
  for (const b of Array.from(document.querySelectorAll<HTMLButtonElement>(".grant-twist"))) {
    b.addEventListener("click", () => {
      const key = b.dataset.group!;
      const open = !expandedGrants.delete(key);
      if (open) expandedGrants.add(key);
      b.closest(".grant-group")?.querySelector(".grant-tools")?.classList.toggle("hidden", !open);
      b.setAttribute("aria-expanded", String(open));
      b.title = `${open ? "Hide" : "Show"} the tools under this`;
      // No repaint here, so no pending anything: the group can be brought into view at once,
      // because the element is still the one that was clicked.
      if (open) {
        b.closest(".grant-group")?.scrollIntoView({ block: "nearest", behavior: scrollBehaviour() });
      }
    });
  }
  for (const box of Array.from(document.querySelectorAll<HTMLInputElement>(".grant-all"))) {
    box.addEventListener("change", () => {
      const key = box.dataset.group!;
      for (const c of Array.from(
        document.querySelectorAll<HTMLInputElement>(`.grant[data-group="${CSS.escape(key)}"]`),
      )) {
        c.checked = box.checked;
      }
      box.indeterminate = false;
    });
  }
  for (const c of Array.from(document.querySelectorAll<HTMLInputElement>(".grant"))) {
    c.addEventListener("change", () => syncGrantGroup(c.dataset.group!));
  }
}

function clientsHtml(snap: Snapshot, rules: IdentityRule[], access: Access): string {
  const clients = clientsOf(rules, access);
  const issued = justIssued ? issuedPanelHtml() : "";

  const issueForm = issuingToken
    ? `<div class="card">
         <h3>Issue a token</h3>
         <div class="meta">
           A new token starts able to do nothing. Tick what this client may call; you can
           change it later on its own row.
         </div>
         <div class="row">
           <input id="token-name" class="f-wide" type="text" aria-label="What the token is for" placeholder="What is it for? e.g. Claude Desktop" />
           <button id="issue" class="primary">Issue</button>
           <button id="issue-cancel" class="ghost">Cancel</button>
         </div>
         ${grantPickerHtml(snap)}
       </div>`
    : "";

  return `${issued}<div class="card">
      <h3>Clients</h3>
      <div class="meta">
        Who calls this gateway: what each may do, and what it presents to prove it is itself.
      </div>
      <div class="row">
        <button id="issue-open" class="primary" data-reveals="#token-name"
                ${issuingToken ? "disabled" : ""}>Issue a token…</button>
      </div>
    </div>${issueForm}${
      clients.length
        ? clients.map((c) => clientCard(c, snap, access.owner)).join("")
        : `<div class="card"><div class="meta">
             Nobody yet. Issue a token, or let a client call and answer the approval.
           </div></div>`
    }`;
}

/// The one-time reveal of a freshly minted token.
function issuedPanelHtml(): string {
  if (!justIssued) return "";
  return `<div class="card">
         <h3>Token issued</h3>
         <div class="notice warn">
           <strong>Copy it now — this is the only time it is shown.</strong>
           <div class="meta">
             Only a digest is stored, so it cannot be recovered. If it is lost, revoke it and
             issue another.
           </div>
         </div>
         <div class="row">
           <code id="new-secret" class="secret">${esc(justIssued.secret)}</code>
           <button id="copy-new" class="primary">Copy</button>
         </div>
         ${
           justIssued.replaced.length
             ? `<div class="notice">
                  <strong>That identity already had rules, now replaced by what you ticked.</strong>
                  <div class="meta">
                    Was: ${justIssued.replaced.map((r) => `<code>${esc(r)}</code>`).join(", ")}.
                    An identity can arrive pre-seeded by a pack; keeping a wildcard allow would
                    have made this token wider than you asked for.
                  </div>
                </div>`
             : ""
         }
         <div class="meta" style="margin-top:8px">
           Authenticates as <code>${esc(justIssued.identity)}</code>.
           ${
             justIssued.allowed.length
               ? `It may call ${justIssued.allowed.map((t) => `<code>${esc(t)}</code>`).join(", ")}.`
               : `It can call nothing yet — grant tools on the Upstream screen.`
           }
         </div>
         <div class="row">
           <button id="bundle-new" class="ghost">Claude Desktop bundle\u2026</button>
           <button id="dismiss-new" class="ghost">Done</button>
         </div>
         <div class="meta">
           Desktop installs a bundle and asks for the token; every other client takes a URL and
           an <code>Authorization</code> header. The address is on this screen, under
           <strong>This gateway</strong>.
         </div>
       </div>`;
}

// ---- Who may call what (rendered inside Upstream) ---------------------------

// ---- Upstream --------------------------------------------------------------
// The caller's side of the gateway: what is waiting on a decision, the tools callers can see,
// and which of them each client may use. An approval is a client asking for access and
// "allow always" writes a rule, so keeping the three apart would have split one job across
// three screens.

/// The tool being re-labelled, if any. Editing one at a time keeps the rest of the screen
/// live, which matters when an approval can arrive while you are typing.
let editingTool: { name: string; new_name: string; description: string } | null = null;
/// The snapshot the screen was last drawn from, so a click can find the row it belongs to
/// without another round trip.
let lastSnapshot: Snapshot | null = null;

function upstreamIsBeingEdited(): boolean {
  if (!$("#upstream").innerHTML) return false;
  const el = document.activeElement;
  return (
    el instanceof HTMLElement &&
    $("#upstream").contains(el) &&
    (isTyping(el) || el instanceof HTMLSelectElement)
  );
}

/// One tool inside its service's list, or the editor when that is the tool being renamed.
///
/// This used to be a separate card listing every tool in the gateway, which meant the same
/// tools appeared twice on one screen — once under the service they come from, and once in a
/// flat table that repeated the service in a "Goes to" column. Editing belongs where the tool
/// already is.
function toolRow(t: ToolInfo): string {
  if (editingTool?.name === t.name) {
    return `<tr role="row">
      <td role="cell" colspan="2">
        <div class="row">
          <input id="tf-name" class="f-name" aria-label="Name" value="${esc(editingTool.new_name)}" />
          <input id="tf-desc" class="f-wide" aria-label="Description" value="${esc(editingTool.description)}"
                 placeholder="what a caller should understand this does" />
        </div>
        <div class="row">
          <button id="tf-save" class="primary">Save</button>
          <button id="tf-cancel" class="ghost">Cancel</button>
          <span class="meta">
            Renaming carries each client's permission across with it. What it calls downstream
            does not change.
          </span>
        </div>
      </td>
    </tr>`;
  }
  const facts = [
    t.read_only ? "Only reads" : "",
    t.idempotent ? "Repeating a finished request returns the first result" : "",
    t.rate_limit
      ? `At most ${t.rate_limit.per_hour} an hour, ${t.rate_limit.min_spacing_secs} s apart`
      : "",
  ].filter(Boolean);
  return `<tr role="row">
    <td role="cell"><code>${brk(t.name)}</code>
      ${t.description ? `<div class="meta">${esc(t.description)}</div>` : ""}
      ${
        // What it actually spawns. "exec" on its own says nothing about what you are allowing,
        // and until now the only way to find out was to open the configuration file.
        t.command ? `<div class="meta cmdline">Runs <code>${brk(t.command)}</code></div>` : ""
      }
      ${facts.length ? `<div class="meta">${facts.map(esc).join(" · ")}</div>` : ""}</td>
    <td role="cell" class="tool-acts">
      <button class="ghost tf-edit" data-name="${esc(t.name)}">Edit</button>
      <button class="ghost tf-export" data-name="${esc(t.name)}">Export</button>
      <button class="danger tf-delete" data-name="${esc(t.name)}">Delete</button>
    </td>
  </tr>`;
}

async function renderUpstream(snap: Snapshot): Promise<void> {
  if (upstreamIsBeingEdited()) return;
  const [rules, access] = await Promise.all([
    invoke<IdentityRule[]>("identities"),
    invoke<Access>("access"),
  ]);
  // The super token's Copy button and the revoke prompt both read this. Lost once when Access
  // folded into Upstream, and nothing failed: Copy just left the clipboard as it was.
  lastAccess = access;

  // Composed and written as one string. Painting the parts separately would mean the wrapper's
  // own HTML never matching what is in the DOM, so the screen would rebuild every five seconds
  // however little had changed — which is the thing this is here to stop.
  const html = gatewayCard(access) + `<div id="identities">${clientsHtml(snap, rules, access)}</div>`;
  if (!paint($("#upstream"), html)) return;

  wireClients();
}

/// Show one tool as a pack, to copy or to keep.
///
/// A pack rather than just its `[[tool]]` block, because a tool alone will not import: it names
/// an upstream or a script that has to travel with it. Shown rather than saved straight away —
/// most of the time this is wanted on a clipboard, and being able to read it before it lands
/// anywhere is the difference between exporting and hoping.
async function exportTool(name: string): Promise<void> {
  let toml: string;
  try {
    toml = await invoke<string>("export_tool", { tool: name });
  } catch (e) {
    void say(String(e));
    return;
  }
  await stepModal(
    `${name} as a pack`,
    "xl",
    () => `<div class="meta">
        Importable as it stands, here or on another machine: it carries the upstream this tool
        proxies to or the script it runs, and the standing decisions that name it. A credential
        never travels — the pack names the environment variable to read it from instead.
      </div>
      <pre class="script-body">${esc(toml)}</pre>
      <div class="row modal-foot">
        <button id="ex-copy" class="primary">Copy</button>
        <button id="ex-file" class="ghost">Save to a file\u2026</button>
        <button id="ex-done" class="ghost">Done</button>
      </div>`,
    () => {
      $("#ex-copy")?.addEventListener("click", (e) =>
        void copy(toml, e.currentTarget as HTMLElement),
      );
      $("#ex-file")?.addEventListener("click", async () => {
        try {
          const where = await invoke<string | null>("save_text", {
            suggestedName: `${name}.toml`,
            contents: toml,
          });
          if (where) {
            endStep();
            await say(`Written to ${where}.`, "Exported");
          }
        } catch (e) {
          void say(String(e));
        }
      });
      $("#ex-done")?.addEventListener("click", () => endStep());
    },
  );
}

function wireToolFace(): void {
  for (const b of Array.from(document.querySelectorAll<HTMLButtonElement>(".tf-edit"))) {
    b.addEventListener("click", () => {
      const t = lastSnapshot?.tools.find((x) => x.name === b.dataset.name);
      if (!t) return;
      editingTool = { name: t.name, new_name: t.name, description: t.description };
      // The editor renders inside the service's own list, so that list has to stay open —
      // otherwise clicking Edit collapses the very row you are editing.
      expanded.add(t.upstream ?? LOCAL_KEY);
      pendingReveal = "#tf-name";
      redrawActions();
    });
  }
  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".tf-delete"))) {
    b.addEventListener("click", async () => {
      const name = b.dataset.name!;
      if (
        !(await ask(
          `Delete ${name}?\n\n` +
            `Clients stop seeing it. Any standing allow or deny for it goes too, so a tool ` +
            `added under this name later starts with no access rather than inheriting what ` +
            `this one had.`,
        ))
      ) {
        return;
      }
      let dropped: string[];
      try {
        dropped = await invoke<string[]>("delete_tool", { tool: name });
      } catch (e) {
        void say(String(e));
        return;
      }
      void refresh();
      if (dropped.length) {
        await say(
          // Joined on one line: the dialog renders a blank line as a paragraph break and a
          // single newline as nothing at all, so a list separated by those would run together.
          `${name} is gone, and so are the decisions that named it: ${dropped.join(", ")}.`,
          "Deleted",
        );
      }
    });
  }

  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".tf-export"))) {
    b.addEventListener("click", () => void exportTool(b.dataset.name!));
  }

  $("#tf-cancel")?.addEventListener("click", () => {
    editingTool = null;
    redrawActions();
  });
  $("#tf-save")?.addEventListener("click", async () => {
    const e = editingTool;
    if (!e) return;
    const newName = ($("#tf-name") as HTMLInputElement).value;
    const description = ($("#tf-desc") as HTMLInputElement).value;
    let out: { config_path: string; moved: string[]; kept: string[] };
    try {
      out = await invoke("set_tool_face", { name: e.name, newName, description });
    } catch (err) {
      void say(String(err));
      return;
    }
    editingTool = null;

    const moved = out.moved.length
      ? `\n\nPermissions carried across: ${out.moved.join(", ")}`
      : "";
    // Worth saying plainly: a dropped rule means a client's access is whatever the new name
    // already said, which may not be what it had a moment ago.
    const kept = out.kept.length
      ? `\n\nThese clients already had a rule for that name, which was kept instead: ${out.kept.join(", ")}`
      : "";
    const restart = await ask(
      `Saved to ${out.config_path}.\n\n` +
        `Callers still see the old name until the gateway restarts. Restart now?\n\n` +
        `${RESTART_WARNS}${moved}${kept}`,
    );
    if (restart) {
      await invoke("restart_app");
    } else {
      await refresh();
    }
  });
}

function wireClients(): void {
  wireGrantPicker();
  for (const h of Array.from(document.querySelectorAll<HTMLElement>(".svc-head[data-client]"))) {
    onToggle(h, () => {
      const key = h.dataset.client!;
      if (!expandedClients.delete(key)) {
        expandedClients.add(key);
        pendingReveal = `.svc-head[data-client="${CSS.escape(key)}"]`;
      }
      void refresh();
    });
  }

  for (const b of Array.from(document.querySelectorAll<HTMLButtonElement>(".cl-add"))) {
    b.addEventListener("click", async () => {
      const identity = b.dataset.identity!;
      const pick = (cls: string): string =>
        (document.querySelector(`.${cls}[data-identity="${CSS.escape(identity)}"]`) as
          | HTMLSelectElement
          | null)?.value ?? "";
      try {
        await invoke("set_identity", {
          identity,
          tool: pick("cl-tool"),
          decision: pick("cl-decision") as Decision,
        });
      } catch (e) {
        void say(String(e));
      }
      await refresh();
    });
  }

  for (const b of Array.from(document.querySelectorAll<HTMLButtonElement>(".cl-forget"))) {
    b.addEventListener("click", async () => {
      try {
        await invoke("forget_identity", { identity: b.dataset.identity, tool: b.dataset.tool });
      } catch (e) {
        void say(String(e));
      }
      await refresh();
    });
  }

  $("#reveal")?.addEventListener("click", () => {
    revealSuper = !revealSuper;
    void refresh();
  });
  $("#copy-super")?.addEventListener("click", (e) => {
    if (lastAccess) void copy(lastAccess.super_token, e.currentTarget as HTMLElement);
  });

  $("#issue-open")?.addEventListener("click", () => {
    issuingToken = true;
    void refresh();
  });
  $("#issue-cancel")?.addEventListener("click", () => {
    issuingToken = false;
    void refresh();
  });
  wireIssue();
  wireIssuedPanel();
  wireRevoke();
}

// ---- Access ----------------------------------------------------------------
// The super token can call everything. An issued token authenticates as an identity of its
// own, and the rules on Upstream decide what it may do — so this screen mints and revokes,
// and permissions live where permissions already live.

// A freshly issued secret, held only until the operator dismisses it. It cannot be recovered
// afterwards, so it is never re-fetched and never stored.
let justIssued: Issued | null = null;
let revealSuper = false;
/// The token list the Access screen last drew, so revoking can tell whether it is taking the
/// final credential for an identity.
let lastAccess: Access | null = null;
// Saved to the file but not yet running. The status panel reports what is live; the form has
// to keep showing what will apply, or a save the operator declined to restart for looks lost.
let publishPending: Saved | null = null;
// Set by any edit to the publish form, cleared when it is saved. A field the operator has
// filled in but not saved must survive a background refresh.
let publishDirty = false;
/// Set when the operator asks for the Access fields on a reach that does not need them —
/// defence in depth is theirs to choose, it just should not be the default clutter.
let accessAnyway = false;
// Restarting relaunches the process, so the window disappears and comes back. Said out loud in
// every prompt that offers it: unannounced, it reads as the app having crashed.
const RESTART_WARNS = "The window will close and reopen — the gateway restarts with it.";
// The URL the panel last rendered, so the copy button has something to hand over without
// re-reading state that may have moved on.
let publishedUrl: string | null = null;

async function copy(text: string, button: HTMLElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    const was = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => (button.textContent = was), 1200);
  } catch {
    void say("Could not reach the clipboard. Select the text and copy it by hand.");
  }
}

/// One token, inside the card for the client it belongs to — so it says nothing about which
/// identity that is. The prefix is shown because it is the only part of a token that survives
/// issuing, and it is how a row is matched to a client's own records.
function tokenRow(t: TokenInfo): string {
  const state = t.revoked_at
    ? `<span class="pill bad">Revoked</span>`
    : `<span class="pill ok">Works</span>`;
  return `<tr role="row">
    <td role="cell">${esc(t.name)} <code class="meta token-id">ghd_${esc(t.id)}…</code></td>
    <td role="cell" class="meta">${t.last_used_at ? ago(t.last_used_at) : "Never used"}</td>
    <td role="cell">${state}</td>
    <td role="cell">${
      t.revoked_at
        ? ""
        : `<button class="ghost revoke" data-id="${esc(t.id)}" data-name="${esc(t.name)}" data-identity="${esc(t.identity)}">Revoke</button>`
    }</td>
  </tr>`;
}

/// `pill` is typed to the three meanings the stylesheet knows rather than to `string`, because
/// this map is the one place a pill class is written by hand rather than earned through
/// `PILL_MEANING`. It said `error` — a selector that no longer exists — and so the row that tells
/// you the gateway is open to the public internet rendered in the same neutral grey as the row
/// that tells you it is not. The type is now what stops that, not a reviewer noticing.
const REACH: Record<Reach, { pill: "ok" | "bad" | "waiting"; label: string; who: string }> = {
  loopback: { pill: "ok", label: "This machine only", who: "Nothing off this machine can reach the gateway." },
  tailnet: { pill: "ok", label: "Your tailnet", who: "Devices signed in to your tailnet can reach it. The public internet cannot." },
  internet: { pill: "bad", label: "The public internet", who: "Anything that can resolve the hostname can reach it." },
};

const BACKENDS: { value: string; label: string; hint: string }[] = [
  { value: "none", label: "Nobody — this machine only", hint: "Nothing off this machine can reach the gateway." },
  { value: "auto", label: "Whatever this machine is set up for", hint: "Uses an existing Cloudflare tunnel if there is one, otherwise publishes nothing." },
  { value: "tailscale", label: "My tailnet (Tailscale)", hint: "Needs Tailscale on this machine and on whatever calls it. No Cloudflare account, no DNS, no certificate — and joining your tailnet is itself a second factor." },
  { value: "cloudflare", label: "The public internet (Cloudflare Tunnel)", hint: "For callers that cannot be on your tailnet, like a Worker or a hosted agent. Cloudflare Access is required." },
];

function publishEditor(f: PublishForm, pending: Saved | null): string {
  const banner = pending
    ? `<div class="notice">
         <strong>Saved. Not applied until the gateway restarts.</strong>
         <div class="meta">
           Written to <code>${esc(pending.config_path)}</code>. Above is what is running now;
           below is what will run.
           ${pending.warnings.map((w) => `<div>${esc(w)}</div>`).join("")}
         </div>
         <div class="row"><button id="pub-restart" class="primary">Restart now</button></div>
       </div>`
    : "";

  const options = BACKENDS.map(
    (b) => `<option value="${b.value}"${b.value === f.via ? " selected" : ""}>${esc(b.label)}</option>`,
  ).join("");

  return `<div class="card">
    <h3>Change how it is published</h3>
    <div class="meta">
      Saved to the config file and applied on restart. Publishing to the public internet
      without Cloudflare Access in front is refused, not warned about.
    </div>
    ${banner}

    <div class="row">
      <label class="meta" for="pub-via" data-lab>Reachable by</label>
      <select id="pub-via" class="f-wide">${options}</select>
    </div>
    <div class="meta" id="pub-hint" style="margin-top:6px">
      ${esc(BACKENDS.find((b) => b.value === f.via)?.hint ?? "")}
    </div>

    <div id="pub-cloudflare" class="${f.via === "cloudflare" || f.via === "auto" ? "" : "hidden"}">
      <div class="row">
        <label class="meta" for="pub-hostname" data-lab>Hostname</label>
        <input id="pub-hostname" type="text" class="f-wide"
               placeholder="gatehound.yourdomain.com" value="${esc(f.hostname)}" />
      </div>
      <div class="meta">
        The hostname your tunnel routes here. Only used to show you a URL — the routing itself
        is the tunnel's own configuration.
      </div>
      <div class="row">
        <label class="meta" for="pub-token" data-lab>Tunnel token</label>
        <!-- "new-password" rather than "off": browsers ignore "off" on a password field and
             offer a saved website password, and this one is blank-means-keep, so an autofill
             nobody noticed would replace the stored tunnel token on the next save. -->
        <input id="pub-token" type="password" autocomplete="new-password" class="f-wide"
               placeholder="${f.has_token ? "Stored. Leave blank to keep it" : "paste a remotely-managed tunnel's token"}" />
        ${f.has_token ? `<button id="pub-forget" class="ghost">Forget</button>` : ""}
      </div>
      <div class="meta">
        From <strong>Zero Trust → Networks → Tunnels</strong>. With one there is no
        <code>cloudflared</code> login and no config file on disk. It is stored in the config
        file, which lives in your user directory, not in any repository.
        ${f.token_env ? `Currently read from <code>${esc(f.token_env)}</code> when that variable is set.` : ""}
      </div>
    </div>

    <div id="pub-tailscale" class="${f.via === "tailscale" ? "" : "hidden"}">
      <label class="check" style="margin-top:10px">
        <input id="pub-funnel" type="checkbox" ${f.funnel ? "checked" : ""} />
        <span>Tailscale Funnel — open it to the public internet too</span>
      </label>
      <div class="meta">
        Off, only your tailnet can reach it and that is the second factor. On, it is as exposed
        as a tunnel, so Access is required for it as well.
      </div>
    </div>

    <h3 class="sub">Cloudflare Access</h3>

    <!-- Shown when it is needed or already set. Hidden, never removed: the fields are read
         back by id on save, so a missing one would read as blank and quietly clear whatever
         was configured. -->
    <div id="pub-access-off" class="hidden">
      <div class="meta">
        Not needed for this — nothing that could reach the gateway would get past it without
        already having proved something.
        <button id="pub-access-anyway" class="ghost">Set it up anyway</button>
      </div>
    </div>
    <div id="pub-access">
      <div class="meta">
        The second factor: every request is checked at Cloudflare's edge before it reaches this
        machine. Required for anything on the public internet. Both fields come from the Access
        application guarding the gateway's hostname — not the one guarding any other site.
      </div>
      <div class="row">
        <label class="meta" for="pub-team" data-lab>Team domain</label>
        <input id="pub-team" type="text" class="f-wide"
               placeholder="yourteam.cloudflareaccess.com" value="${esc(f.access_team_domain)}" />
      </div>
      <div class="row">
        <label class="meta" for="pub-aud" data-lab>AUD tag</label>
        <input id="pub-aud" type="text" class="f-wide"
               placeholder="from the application's Overview tab" value="${esc(f.access_aud)}" />
      </div>
    </div>

    <div class="row">
      <button id="pub-save" class="primary" disabled>Save</button>
      <button id="pub-discard" class="ghost" disabled>Discard</button>
      <span class="meta">Leave both Access fields blank to turn it off.</span>
    </div>
    <div id="pub-paused" class="meta hidden">
      The panel above has stopped refreshing so it cannot overwrite what you are typing. Save
      or discard to see live status again.
    </div>
  </div>`;
}

function publishPanel(p: PublishInfo): string {
  const st = p.state;
  publishedUrl = st.state === "published" ? st.url : null;
  const reach: Reach = st.state === "published" ? st.reach : "loopback";
  const r = REACH[reach];

  // The configured backend is a request; the state is the outcome. Saying both only helps
  // when they differ — otherwise it reads as the same fact twice.
  // "Started" and "carrying traffic" are different claims, and only the backend can settle
  // the second one. Saying "connected" for a tunnel that never registered is how the panel
  // would send someone hunting through Cloudflare for a fault that is on this machine.
  const liveness =
    st.state === "published"
      ? st.confirmed
        ? ` <span class="pill ok">Connected</span>`
        : ` <span class="pill">Starting…</span>`
      : "";

  const backend =
    st.state === "not_published"
      ? p.configured === "none"
        ? "none, by configuration"
        : `none — <code>${esc(p.configured)}</code> found nothing set up on this machine`
      : st.state === "failed"
        ? `<code>${esc(st.via)}</code> <span class="pill bad">Failed</span>`
        : (st.via === p.configured
            ? `<code>${esc(st.via)}</code>`
            : `<code>${esc(st.via)}</code> <span class="meta">(configured: ${esc(p.configured)})</span>`) +
          liveness;

  const url =
    st.state === "published" && st.url
      ? `<tr><td class="meta">Public URL</td><td>
           <code>${brk(st.url)}</code>
           <button id="copy-url" class="ghost">Copy</button>
         </td></tr>`
      : st.state === "published"
        ? `<tr><td class="meta">Public URL</td><td class="meta">
             Running, but the backend did not report a hostname. Set
             <code>publish.cloudflare.hostname</code> so this can be copied.
           </td></tr>`
        : "";

  const factor =
    p.second_factor.kind === "access"
      ? `Cloudflare Access <span class="meta">(${esc(p.second_factor.team_domain)})</span>`
      : p.second_factor.kind === "reach"
        ? `<span class="meta">${
            p.second_factor.reach === "loopback"
              ? "Not needed — nothing off this machine can reach it."
              : "Not needed — a device had to join your tailnet to get here."
          }</span>`
        : `<span class="pill bad">Nothing</span>`;

  // Only worth shouting about when it is actually true right now: an internet reach with the
  // token as the only factor. A configuration that intends that but has not started is the
  // config validator's business, not the panel's.
  const exposed =
    reach === "internet" && p.second_factor.kind === "none"
      ? `<div class="notice warn">
           <strong>A token is all that protects this gateway.</strong>
           <div class="meta">
             Anyone who learns a token has whatever that token may call, from anywhere.
             Put Cloudflare Access in front, below, or publish over Tailscale instead so only
             your own devices can reach it.
           </div>
         </div>`
      : "";

  const failed =
    st.state === "failed"
      ? `<div class="notice error">
           <strong>${esc(st.via)} could not start.</strong>
           <div class="meta">${esc(st.error)}</div>
           <div class="meta">
             The gateway is still serving on loopback, so anything on this machine keeps
             working — it just is not reachable from anywhere else.
           </div>
         </div>`
      : "";

  const starting =
    st.state === "published" && !st.confirmed && st.via === "cloudflare"
      ? `<div class="meta" style="margin-top:8px">
           <code>cloudflared</code> is running but has not reported a registered connection
           yet. That is normal for a few seconds after start; if it persists, the tunnel is up
           locally but not reaching Cloudflare — check the tunnel's credentials or token.
         </div>`
      : "";

  const hint =
    st.state === "not_published" && p.configured !== "none"
      ? `<div class="meta" style="margin-top:8px">
           To publish it, set <code>publish.via</code> to <code>"tailscale"</code> (your
           devices only, no account beyond Tailscale) or <code>"cloudflare"</code> (a public
           hostname, which needs Access in front) in the config file, then restart.
         </div>`
      : "";

  return `<div class="card">
    <h3>Reachable from</h3>
    ${failed}${exposed}
    <table class="kv"><tbody>
      <tr>
        <td class="meta">Who can reach it</td>
        <td><span class="pill ${r.pill}">${esc(r.label)}</span></td>
      </tr>
      <tr><td class="meta">Published by</td><td>${backend}</td></tr>
      ${url}
      <tr><td class="meta">In front of it</td><td>${factor}</td></tr>
    </tbody></table>
    <div class="meta" style="margin-top:8px">${esc(r.who)}</div>
    ${starting}${hint}
  </div>`;
}

/// Whether rewriting the Network screen right now would destroy something the operator is in
/// the middle of.
///
/// The screen is rebuilt wholesale every five seconds. Without this, typing a 64-character AUD
/// into the publish form is impossible: the field is replaced mid-keystroke. Editing wins over
/// freshness here — nothing on this screen changes so fast that a few seconds' delay matters,
/// and a save re-renders it anyway.
function networkIsBeingEdited(): boolean {
  if (!$("#network").innerHTML) return false;
  if (publishDirty) return true;
  const el = document.activeElement;
  return (
    el instanceof HTMLElement &&
    $("#network").contains(el) &&
    (isTyping(el) || el instanceof HTMLSelectElement)
  );
}

/// Everything the publish form does once it is on screen.
///
/// Its own function because the Network screen re-renders on a timer, so the handlers are
/// attached fresh each time — and because it is the one screen where a background rebuild
/// would otherwise throw away what the operator is typing.
function wirePublishForm(): void {
  const pubUrl = publishedUrl;
  if (pubUrl) {
    $("#copy-url")?.addEventListener("click", (e) => copy(pubUrl, e.currentTarget as HTMLElement));
  }

  // The backend picked decides which fields matter, so the form follows the choice rather
  // than showing every option at once and letting the operator work out which apply.
  const viaSelect = $("#pub-via") as HTMLSelectElement | null;
  const syncVia = (): void => {
    const via = viaSelect?.value ?? "";
    $("#pub-hint").textContent = BACKENDS.find((b) => b.value === via)?.hint ?? "";
    $("#pub-cloudflare").classList.toggle("hidden", via !== "cloudflare" && via !== "auto");
    $("#pub-tailscale").classList.toggle("hidden", via !== "tailscale");

    // Access only earns its space when something could reach the gateway that has not already
    // proved anything. Loopback and a tailnet have; `auto` might resolve to a tunnel, so it
    // counts. Still shown when it is already configured, or nobody could ever turn it off.
    const funnel = ($("#pub-funnel") as HTMLInputElement | null)?.checked ?? false;
    const needed =
      via === "cloudflare" || via === "auto" || (via === "tailscale" && funnel);
    const configured =
      (($("#pub-team") as HTMLInputElement | null)?.value.trim() ?? "") !== "" ||
      (($("#pub-aud") as HTMLInputElement | null)?.value.trim() ?? "") !== "";
    const show = needed || configured || accessAnyway;
    $("#pub-access").classList.toggle("hidden", !show);
    $("#pub-access-off").classList.toggle("hidden", show);
  };
  viaSelect?.addEventListener("change", syncVia);
  // Funnel turns a tailnet into the public internet, so it changes the answer.
  $("#pub-funnel")?.addEventListener("change", syncVia);
  $("#pub-access-anyway")?.addEventListener("click", () => {
    accessAnyway = true;
    syncVia();
  });

  // The kind-specific blocks carry their initial state in the markup; the Access block cannot,
  // because whether to show it depends on the Funnel checkbox and on whether the fields
  // already hold anything. Settle it once, here.
  syncVia();

  // Marking the form dirty stops the background refresh rebuilding it, so it also has to say
  // that the status above has gone still — otherwise the panel looks frozen for no reason.
  const markDirty = (): void => {
    publishDirty = true;
    $("#pub-paused").classList.remove("hidden");
    // Enabled only once there is something to act on, so the buttons say whether the form has
    // been touched without a separate label for it.
    ($("#pub-save") as HTMLButtonElement).disabled = false;
    ($("#pub-discard") as HTMLButtonElement).disabled = false;
  };
  for (const el of Array.from(
    document.querySelectorAll<HTMLElement>(
      "#pub-via, #pub-hostname, #pub-token, #pub-funnel, #pub-team, #pub-aud",
    ),
  )) {
    el.addEventListener("input", markDirty);
    el.addEventListener("change", markDirty);
  }

  $("#pub-discard")?.addEventListener("click", () => {
    publishDirty = false;
    // Both of these are part of "put it back how it was": one revealed the Access block, and
    // the other is why the fields on screen no longer match the HTML that produced them.
    accessAnyway = false;
    forgetPainted($("#network"));
    void refresh();
  });

  // Blank means "keep what is stored", so forgetting a token has to be said out loud.
  let forgetToken = false;
  $("#pub-forget")?.addEventListener("click", (e) => {
    forgetToken = !forgetToken;
    const b = e.currentTarget as HTMLButtonElement;
    b.textContent = forgetToken ? "Will forget" : "Forget";
    b.classList.toggle("danger", forgetToken);
  });

  $("#pub-save")?.addEventListener("click", async () => {
    const value = (id: string): string => ($(id) as HTMLInputElement | null)?.value ?? "";
    const typed = value("#pub-token");
    let saved: Saved;
    try {
      saved = await invoke<Saved>("set_publish", {
        edit: {
          via: viaSelect?.value ?? "auto",
          hostname: value("#pub-hostname"),
          funnel: ($("#pub-funnel") as HTMLInputElement | null)?.checked ?? false,
          // null keeps the stored token; "" forgets it. The window is never given the value,
          // so an untouched field cannot mean "send back what you have".
          token: typed ? typed : forgetToken ? "" : null,
          access_team_domain: value("#pub-team"),
          access_aud: value("#pub-aud"),
        },
      });
    } catch (e) {
      void say(String(e));
      return;
    }

    publishPending = saved;
    publishDirty = false;
    const warnings = saved.warnings.length ? `\n\n${saved.warnings.join("\n\n")}` : "";
    const restart = await ask(
      `Saved to ${saved.config_path}.\n\n` +
        `The gateway is still published the way it started. Restart now to apply?\n\n` +
        `${RESTART_WARNS}${warnings}`,
    );
    if (restart) {
      await invoke("restart_app");
    } else {
      await refresh();
    }
  });

  $("#pub-restart")?.addEventListener("click", () => void invoke("restart_app"));
}

async function renderNetwork(): Promise<void> {
  if (networkIsBeingEdited()) return;
  const pub_ = await invoke<PublishInfo>("publish_state");

  const html =
    publishPanel(pub_) + publishEditor(publishPending?.form ?? pub_.form, publishPending);
  if (!paint($("#network"), html)) return;

  wirePublishForm();
}

function wireIssue(): void {
  $("#issue")?.addEventListener("click", async () => {
    const name = ($("#token-name") as HTMLInputElement).value;
    const tools = Array.from(
      document.querySelectorAll<HTMLInputElement>(".grant:checked"),
    ).map((c) => c.value);
    try {
      justIssued = await invoke<Issued>("issue_token", { name, tools });
      issuingToken = false;
    } catch (e) {
      void say(String(e));
      return;
    }
    await refresh();
  });
}

/// The one-time reveal: copying it, and dismissing it.
function wireIssuedPanel(): void {
  $("#copy-new")?.addEventListener("click", (e) => {
    if (justIssued) void copy(justIssued.secret, e.currentTarget as HTMLElement);
  });
  $("#dismiss-new")?.addEventListener("click", () => {
    justIssued = null;
    void refresh();
  });
  $("#bundle-new")?.addEventListener("click", () => {
    if (justIssued) void saveBundle(justIssued.identity);
  });
  for (const b of Array.from(document.querySelectorAll<HTMLElement>(".cl-bundle"))) {
    b.addEventListener("click", () => void saveBundle(b.dataset.identity!));
  }
}

/// Write a Claude Desktop bundle for one client.
///
/// The token is not in it. Desktop declares it as a field to fill at install and keeps it in
/// the keychain, which is what makes the file safe to leave in a Downloads folder — and is
/// worth saying, because a file named after a client looks like it should hold one.
async function saveBundle(identity: string): Promise<void> {
  let where: string | null;
  try {
    where = await invoke<string | null>("save_client_bundle", { identity });
  } catch (e) {
    void say(String(e));
    return;
  }
  if (!where) return;
  await say(
    `Written to ${where}.\n\n` +
      `Open it to install, or drag it onto Claude Desktop's Settings \u2192 Extensions. It ` +
      `will ask for the token; paste the one issued for ${identity}.\n\n` +
      `The bundle carries no token and no tools of its own \u2014 it points Desktop at this ` +
      `gateway, and what it may call is still decided here.`,
    "Bundle saved",
  );
}

function wireRevoke(): void {
  document.querySelectorAll<HTMLButtonElement>(".revoke").forEach((b) => {
    b.addEventListener("click", async () => {
      const identity = b.dataset.identity ?? "";
      if (!(await ask(`Remove "${b.dataset.name}"?\n\nIts next request is refused, the token is gone from the list, and the name is free to use again. The live log keeps the record.`))) return;

      // Revoking kills the credential, not the name it authenticated as — and the permissions
      // are keyed by the name. Leaving them is right when another token still uses it, and
      // misleading when this was the last one, so the choice has to be put rather than
      // guessed. Offered only when nothing else can still authenticate as that identity.
      // Whether anything else can still authenticate as this name once this one is gone.
      const lastOne = !lastAccess?.tokens.some(
        (t) => t.identity === identity && !t.revoked_at && t.id !== b.dataset.id,
      );
      const forgetRules =
        lastOne &&
        identity !== "" &&
        await ask(
          `That was the last token for "${identity}".\n\n` +
            `Its permissions stay unless you remove them — nothing can use them while no ` +
            `credential resolves to that name, but they will apply again to anything that ` +
            `later does, and until then they read as live access.\n\n` +
            `Remove them too, and drop the client from this list?`,
        );

      let out: { identity: string | null; forgot: string[] };
      try {
        out = await invoke("revoke_token", { id: b.dataset.id, forgetRules });
      } catch (e) {
        void say(String(e));
        return;
      }
      if (out.forgot.length) {
        void say(`Removed ${out.forgot.length} rule(s) for ${out.identity}:\n\n${out.forgot.join("\n")}`);
      }
      await refresh();
    });
  });
}

// ---- wiring ----------------------------------------------------------------

/// The large title names the screen; the sidebar item carries the same name.
const SCREEN_TITLES: Record<string, string> = {
  home: "Home", upstream: "Upstream", actions: "Downstream", network: "Network", log: "Live log",
  debug: "Debug",
};

async function show(next: string): Promise<void> {
  // Leaving the Network screen mid-edit would drop the change silently, and an AUD is a
  // 64-character paste nobody wants to do twice. Asking natively means awaiting, so the switch
  // is async now — nothing downstream of it cares, and everything upstream already fires and
  // forgets.
  if (screen === "network" && next !== "network" && publishDirty) {
    if (!(await ask("You have unsaved changes to how the gateway is published. Discard them?"))) {
      return;
    }
    publishDirty = false;
  }
  if (next === "actions") scriptsAreStale();
  screen = next;
  document.querySelectorAll<HTMLElement>(".screen").forEach((s) => s.classList.add("hidden"));
  $(`#${next}`).classList.remove("hidden");
  document
    .querySelectorAll<HTMLButtonElement>("nav button")
    .forEach((b) => {
      const on = b.dataset.screen === next;
      b.classList.toggle("active", on);
      if (on) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
  $("#title").textContent = SCREEN_TITLES[next] ?? next;
  void refresh();
}

let refreshing = false;
/// A refresh asked for while one was already running. Dropping it silently was a quiet way to
/// lose a redraw somebody was waiting on: click during the five-second re-read and the screen
/// simply did not change until the next tick.
let refreshQueued = false;

async function refresh(): Promise<void> {
  if (refreshing) {
    refreshQueued = true;
    return;
  }
  refreshing = true;
  try {
    do {
      refreshQueued = false;
      const snap = await renderHeader();
      lastSnapshot = snap;
      if (screen === "home") await renderHome(snap);
      else if (screen === "upstream") await renderUpstream(snap);
      else if (screen === "log") await renderLog();
      else if (screen === "actions") await renderActions(snap);
      else if (screen === "network") await renderNetwork();
      else if (screen === "debug") await renderDebug(snap);
      tickTimes();
      applyPendingFocus();
      applyPendingReveal();
    } while (refreshQueued);
  } catch (e) {
    console.error(e);
  } finally {
    refreshing = false;
    refreshQueued = false;
  }
}

document
  .querySelectorAll<HTMLButtonElement>("nav button")
  .forEach((b) => b.addEventListener("click", () => void show(b.dataset.screen!)));

$("#pause").addEventListener("click", async () => {
  const snap = await invoke<Snapshot>("snapshot");
  try {
    await invoke("set_paused", { paused: snap.running });
  } catch (e) {
    void say(String(e));
  }
  await refresh();
});

// The core pushes; the window re-reads. Nothing is inferred from the event payload itself.
// The payload was previously discarded and the whole screen re-read. A logged request is
// the one event with something to say beyond "look again": it names the caller, the service
// and the outcome, which is exactly the path Home draws.
void listen<{ event: string } & Record<string, unknown>>("gateway", (e) => {
  if (e.payload?.event === "request_logged") {
    traceRequest(e.payload as unknown as RequestLog);
  }
  void refresh();
});
void listen("tray", () => void renderHeader());
void listen<string>("navigate", (e) => void show(e.payload));

void show("home");

/// Redraw the traces whenever the board's own box changes.
///
/// A `resize` listener fires while the window is still settling, so the rects it measures are
/// the ones on the way to the answer rather than the answer — which is how a trace ends up
/// pointing at where a tile used to be. A `ResizeObserver` fires after layout, and catches
/// every cause rather than only the window: a rail re-wrapping, a label getting longer, the
/// card changing width.
const boardWatcher = new ResizeObserver(() => drawBoard());
function watchBoard(): void {
  const board = document.querySelector(".board");
  if (board) boardWatcher.observe(board);
}
/// Whether anybody is looking at this window.
///
/// Closing it hides it rather than quitting — the gateway keeps running in the tray, which is
/// the whole point of a menubar app — so hidden is where this window spends most of its life.
/// Everything that costs something per second or per frame stops there and picks up again on
/// the way back.
function watched(): boolean {
  return shellSaysWatched ?? document.visibilityState !== "hidden";
}

/// Overrides `document.visibilityState` when the shell has told us directly. Whether a hidden
/// webview reports `visibilitychange` is a per-platform accident; the shell hiding the window
/// is not, so when it says, that wins.
let shellSaysWatched: boolean | null = null;

/// Only transitions matter. Called at startup too, where a refresh is already on its way.
let wasWatched = true;

function setWatched(): void {
  const now = watched();
  document.body.classList.toggle("unwatched", !now);
  // Nothing was polled or drawn while it was away, so the first thing it does on return is
  // catch up — otherwise the window would come back showing a five-second-old gateway.
  if (now && !wasWatched) void refresh();
  wasWatched = now;
}
document.addEventListener("visibilitychange", () => {
  // A visibility change the browser noticed is current news; drop the shell's older word.
  shellSaysWatched = null;
  setWatched();
});
void listen<boolean>("watched", (e) => {
  shellSaysWatched = e.payload;
  setWatched();
});
setWatched();

// A slow safety net for anything an event did not cover (a timed-out hold, say). Events still
// arrive and still refresh while hidden; this is only the net, and a net nobody is standing
// under does not need checking twelve times a minute.
setInterval(() => {
  if (watched()) void refresh();
}, 5000);
