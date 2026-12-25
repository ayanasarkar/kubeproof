import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { mockFindings, mockReport } from "../mock";
import { title as findingName } from "../pages/Findings";
import { Bloom, Tabs } from "./extras";
import { reducedMotion, useInView } from "./motion";
import { heading, outline } from "./shared";

/** Title on the left, content on the right. */
function Section({ id, title, note, children }: { id: string; title: string; note: string; children: ReactNode }) {
  return (
    <section id={id} className="grid scroll-mt-16 gap-8 border-b-2 border-line py-20 lg:grid-cols-[380px_1fr] lg:gap-12 lg:py-28">
      <div>
        <h2 className={`text-[33px] leading-[1.15] lg:text-[44px] ${heading}`}>{title}</h2>
        <p className="mt-4 max-w-sm text-muted">{note}</p>
      </div>
      <div className="min-w-0">{children}</div>
    </section>
  );
}

const CHECKS = [
  ["Signature", "Verified with the public keys the issuer publishes.", "Tokens"],
  ["Certificate authority", "Did the CA in the file sign the server's certificate?", "Kubeconfigs"],
  ["Owner", "Ranked low, medium or high, with the reason shown.", "Both"],
  ["Expiry", "Read from the token itself.", "Tokens"],
  ["Revocation", "Not checked. That is why results say possibly live.", "Neither"],
];

const CELLS = 8;
const RUNNABLE = CHECKS.length - 1; // revocation is never run

export function Checks() {
  const [ref, seen] = useInView<HTMLTableElement>();
  const [done, setDone] = useState(() => (reducedMotion() ? RUNNABLE * CELLS : 0));

  useEffect(() => {
    if (!seen || done >= RUNNABLE * CELLS) return;
    const timer = setTimeout(() => setDone(done + 1), 55);
    return () => clearTimeout(timer);
  }, [seen, done]);

  return (
    <Section id="checks" title="What it checks" note="Each answer comes with the check that produced it.">
      <table ref={ref} className="w-full text-left">
        <thead className="border-b-2 border-ink text-sm text-muted">
          <tr>
            <th className="pb-3 font-normal">Check</th>
            <th className="hidden pb-3 font-normal sm:table-cell">How</th>
            <th className="pb-3 text-right font-normal">Applies to</th>
          </tr>
        </thead>
        <tbody>
          {CHECKS.map(([name, how, applies], row) => (
            <tr key={name} className="border-b border-line align-top">
              <th scope="row" className="py-5 pr-4 font-pixel text-base font-normal">
                {name}
                <span className="mt-2 flex gap-1" aria-hidden="true">
                  {Array.from({ length: CELLS }, (_, i) => (
                    <i key={i} className={`size-2 ${row === RUNNABLE ? "border border-muted/50" : row * CELLS + i < done ? (i === CELLS - 1 && done >= (row + 1) * CELLS ? "bg-ok" : "bg-accent") : "bg-line"}`} />
                  ))}
                </span>
                <span className="mt-1 block text-sm font-normal tracking-normal text-muted sm:hidden">{how}</span>
              </th>
              <td className="hidden py-5 pr-4 text-muted sm:table-cell">{how}</td>
              <td className="py-5 text-right text-sm">{applies}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <button type="button" onClick={() => setDone(0)} className="mt-5 font-pixel text-sm text-muted underline decoration-accent decoration-[3px] underline-offset-8 hover:text-ink motion-reduce:hidden">
        Run again
      </button>
    </Section>
  );
}

const COMPARE = [
  ["Gets into a system that isn't yours", "Yes", "No"],
  ["Leaves a login in their audit log", "Yes", "No"],
  ["Who to contact", "You dig around inside", "Likely owner, with evidence"],
  ["Report for the owner", "You write it", "Drafted for you, coming next"],
  ["Confirms it still works", "Yes", "No"],
];

export function Compare() {
  return (
    <Section id="compare" title="Why not just log in?" note="Trying a leaked key means getting into a system that isn't yours.">
      <table className="w-full table-fixed text-left text-[15px]">
        <thead className="border-b-2 border-ink text-sm">
          <tr>
            <th className="w-[40%] pb-3"><span className="sr-only">Question</span></th>
            <th className="pr-3 pb-3 font-normal text-muted">Logging in</th>
            <th className="pb-3 font-pixel font-normal text-accent">KubeProof</th>
          </tr>
        </thead>
        <tbody>
          {COMPARE.map(([question, them, us]) => (
            <tr key={question} className="border-b border-line align-top">
              <th scope="row" className="py-4 pr-3 font-semibold">{question}</th>
              <td className="py-4 pr-3 text-muted">{them}</td>
              <td className="py-4 font-semibold">{us}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}

export function Report() {
  return (
    <Section id="report" title="What you send the owner" note="The evidence, without the secret. This is a sample: the backend does not write reports yet.">
      <pre className="max-h-96 overflow-auto px bg-subtle p-5 font-mono text-[11px] [--edge:var(--color-line)] sm:text-[13px] leading-6 break-words whitespace-pre-wrap">
        {mockReport(mockFindings[0])}
      </pre>
      <Link to="/findings" className={`${outline} mt-6`}>See sample findings</Link>
    </Section>
  );
}

const CODE = {
  Scanner: {
    command: "go run . -send <folder>",
    text: `$ go run . -send <folder>
token.txt:1
  type         sa_token
  fingerprint  9f2c41d07a5b
  signature    verified
  ca match     not_checked
  status       possibly_live`,
  },
  API: {
    command: "POST http://localhost:8000/api/analyze/",
    text: `POST /api/analyze/
{"credential": "<token or kubeconfig>"}

201 Created
{
  "type": "sa_token",
  "signature": "verified",
  "status": "possibly_live"
}`,
  },
};

export function Developers() {
  const [tab, setTab] = useState<keyof typeof CODE>("Scanner");
  const [copied, setCopied] = useState("Copy");
  const [ref, seen] = useInView<HTMLPreElement>();
  const [typed, setTyped] = useState(0);
  const [first, ...rest] = CODE[tab].text.split("\n");
  // one tick per character of the first line, then one tick per line of output
  const total = first.length + rest.length;
  const at = reducedMotion() ? total : typed;

  useEffect(() => {
    if (!seen || typed >= total) return;
    const timer = setTimeout(() => setTyped(typed + 1), typed < first.length ? 35 : 110);
    return () => clearTimeout(timer);
  }, [seen, typed, total, first.length]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(CODE[tab].command);
      setCopied("Copied");
    } catch {
      setCopied("Copy failed");
    }
    setTimeout(() => setCopied("Copy"), 2000);
  }

  return (
    <Section id="developers" title="Scanner and API" note="A Go tool with no third-party packages scans a folder. The API takes one credential and returns one finding.">
      <div className="px-drop bg-code text-code-ink [--edge:var(--color-ink)]">
        <div className="flex items-center gap-6 border-b border-white/10 px-5">
          <Tabs
            dark
            tabs={[["Scanner", "Scanner"], ["API", "API"]]}
            value={tab}
            onChange={(name) => { setTab(name); setTyped(0); }}
          />
          <button type="button" onClick={copy} className="ml-auto py-2 text-sm text-white/70 hover:text-white">{copied}</button>
        </div>
        <pre ref={ref} className="h-72 overflow-auto p-5 font-mono text-[11px] sm:text-[13px] leading-7">
          {first.slice(0, at)}
          {at < total && <span className="caret inline-block h-[1em] w-[0.6em] translate-y-[2px] bg-accent" aria-hidden="true" />}
          <span className="opacity-0">{first.slice(at)}</span>
          {rest.map((line, i) => (
            <span key={i} className={i < at - first.length ? "" : "opacity-0"}>{`\n${line}`}</span>
          ))}
        </pre>
      </div>
    </Section>
  );
}

const QUESTIONS = [
  ["Does it log in to the cluster?", "No. It uses public keys and the server's certificate, not your credential."],
  ["Do you store what I paste?", "No. Only a fingerprint and the results are saved."],
  ["Can it tell me a credential was revoked?", 'No. That is why results say "possibly live".'],
  ["Which clusters work best?", "GKE tokens name the project and cluster. A self-managed token often says little, and a kubeconfig says more."],
];

export function Faq() {
  return (
    <Section id="faq" title="Questions" note="What it does with your credential, and where it stops.">
      <dl>
        {QUESTIONS.map(([question, answer]) => (
          <div key={question} className="border-b border-line py-6 first:pt-0">
            <dt className="font-pixel text-base font-normal">{question}</dt>
            <dd className="mt-2 max-w-xl text-muted">{answer}</dd>
          </div>
        ))}
      </dl>
    </Section>
  );
}

/** The product itself: the findings list, with sample data. */
export function Product() {
  return (
    <section id="product" className="scroll-mt-16 border-b-2 border-line py-20 lg:py-28">
      <h2 className={`text-[33px] leading-[1.15] lg:text-[44px] ${heading}`}>Every leak in one list</h2>
      <p className="mt-4 mb-10 max-w-xl text-muted">Which cluster, whose it likely is, and what was proven. Select a row to open it.</p>
      <div className="px-drop bg-panel">
        <div className="flex items-center justify-between border-b-[3px] border-ink px-4 py-3 font-pixel text-sm">
          <span>Findings</span>
          <span className="text-muted">Sample data</span>
        </div>
        <ul>
          {mockFindings.map((f) => (
            <li key={f.id} className="border-b-2 border-line last:border-b-0">
              <Link to={`/findings/${f.id}`} className="grid grid-cols-[1fr_auto] items-center gap-x-4 gap-y-1 row-mark px-4 py-4 hover:bg-subtle md:grid-cols-[1.2fr_1.6fr_1fr_1fr]">
                <span className="font-pixel text-base break-all">{findingName(f)}</span>
                <span className="order-3 text-sm text-muted md:order-none">{f.owners[0]?.name ?? "Owner not found"}</span>
                <span className="order-4 text-right text-sm md:order-none md:text-left">{PROOF(f.signature, f.ca_match)}</span>
                <span className="inline-flex items-center justify-self-end gap-2 font-pixel text-xs">
                  <i className={`size-2.5 ${f.status === "possibly_live" ? "bg-accent" : "bg-muted"}`} aria-hidden="true" />
                  {f.status === "possibly_live" ? "Possibly live" : f.status === "expired" ? "Expired" : "Unknown"}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

const PROOF = (signature: string, ca: string) =>
  signature === "verified" ? "Signature verified" : ca === "matched" ? "Certificate matched" : signature === "failed" ? "Signature failed" : "Not verified";

const ROADMAP: [string, string, string[]][] = [
  ["Built", "bg-ok", ["Token and kubeconfig analysis", "Signature and certificate checks", "Folder scanner in Go", "Risk level with reasons", "Saved findings and reports"]],
  ["Next", "bg-accent", ["Testing on a GKE cluster", "Login for the dashboard"]],
  ["Later", "bg-muted", ["Accounts and team workspaces", "Watching repositories for leaks", "Alerts sent to owners"]],
];

export function Roadmap() {
  return (
    <section id="roadmap" className="scroll-mt-16 border-b-2 border-line py-20 lg:py-28">
      <h2 className={`text-[33px] leading-[1.15] lg:text-[44px] ${heading}`}>Where it goes next</h2>
      <p className="mt-4 mb-10 max-w-xl text-muted">A hackathon build today, planned as a service for teams.</p>
      <div className="grid gap-8 lg:grid-cols-3">
        {ROADMAP.map(([when, color, items]) => (
          <Bloom key={when} className="px m-[3px] bg-panel [--edge:var(--color-line)]">
            <h3 className="flex items-center gap-3 border-b-[3px] border-line px-5 py-4 font-pixel text-[22px] font-normal">
              <i className={`size-3.5 ${color}`} aria-hidden="true" />
              {when}
            </h3>
            <ul className="space-y-4 p-5">
              {items.map((item) => <li key={item}>{item}</li>)}
            </ul>
          </Bloom>
        ))}
      </div>
    </section>
  );
}
