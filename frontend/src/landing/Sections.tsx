import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Badge } from "../components/ui";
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
  ["Owner", "The registered owner, proven by a one-time code, or a guess with its reason.", "Both"],
  ["Still alive?", "Re-checked from outside: a removed signing key, a deleted cluster, a new CA, expiry. Seen twice before it counts.", "Both"],
  ["Inside the cluster", "The owner's agent checks the pod, Secret or service account it depends on, and what it may do.", "Owners"],
  ["Logging in with it", "Never. Not to check it, not to prove it dead.", "Nothing"],
];

const CELLS = 8;
const RUNNABLE = CHECKS.length - 1; // logging in is never run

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
  ["Who to contact", "You dig around inside", "The registered owner, sent through KubeProof"],
  ["Kills it", "Only the owner can, if they read your email", "The owner's agent, when they allow it"],
  ["Proves it is dead", "Log in again and see it fail", "A signed certificate anyone can check"],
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
    <Section id="report" title="What you send the owner" note="The evidence, without the secret. This one is a sample.">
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
  Agent: {
    command: "kubeproof-agent run -config agent.json -allow-kill",
    text: `$ kubeproof-agent run -config agent.json -allow-kill
kubeproof-agent 0.1.0: checking for kubeproof.example
finding 12 (legacy_secret): alive, action kill_refused
  a pod still mounts the Secret: ci/builder
finding 14 (bound_pod): dead, action killed
  deleted payments/deployer-6b7f9c-x2k4q
  (its ReplicaSet starts a new one)
  death certificate signed`,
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
    <Section id="developers" title="Scanner, agent and API" note="Two Go tools with no third-party packages: the scanner finds leaks, the agent checks and kills them inside the owner's cluster.">
      <div className="px-drop bg-code text-code-ink [--edge:var(--color-ink)]">
        <div className="flex items-center gap-6 border-b border-white/10 px-5">
          <Tabs
            dark
            tabs={[["Scanner", "Scanner"], ["Agent", "Agent"], ["API", "API"]]}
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
  ["Does it log in to the cluster?", "No. It uses public keys, the server's certificate, and the owner's own cluster answering about its own objects."],
  ["Do you store what I paste?", "No. Only a fingerprint and the results. Guessable secrets get a keyed fingerprint."],
  ["How can you know it is dead without trying it?", "Public signs, each seen twice: the issuer drops the signing key, the cluster is deleted, the CA is replaced, or it expires. Or the owner's agent sees that the pod, Secret or service account it depends on is gone. The agent looks twice, at least 15 seconds apart, because Kubernetes keeps accepting a just-deleted token for about 10 seconds."],
  ["What can the agent change in my cluster?", "Nothing, unless you apply the kill add-on, start the agent with -allow-kill and turn kills on for the cluster. Then it deletes only the exact pod or Secret (matched by UID or a salted hash) that keeps the leaked credential working, only when nothing depends on it, at most 10 an hour."],
  ["Can it ask me before every kill?", "Yes. On the Clusters page, choose “Ask me before each kill”. Each finding then gets an “Approve kill” button, and the agent kills only what a person approved. An approval lasts one hour."],
  ["Can I use it in CI?", "Yes. Add the KubeProof GitHub Action to a workflow. It fails the build when it finds a credential, and writes a report you can upload to GitHub's Security tab."],
  ["Can I run it myself?", "Yes. The scanner, the agent, the backend and the website are in one public repository, and the whole service runs from one Docker image. See DEPLOY.md."],
  ["Which clusters work?", "GKE, EKS and AKS tokens are proven from outside. Any cluster with the agent installed, self-managed ones too, can be checked from inside."],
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
      <h2 className={`text-[33px] leading-[1.15] lg:text-[44px] ${heading}`}>Every leak, and whether it still works</h2>
      <p className="mt-4 mb-10 max-w-xl text-muted">Which cluster, whose it is, what was proven, and whether it is dead yet. Select a row to open it.</p>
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
                <span className="justify-self-end font-pixel text-xs"><Badge value={f.liveness} /></span>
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
  ["Built", "bg-ok", ["Scanner and CI check", "Proof without logging in", "Owners registered by proof of control", "Agent inside the owner's cluster", "Signed death certificates and a hash-chained ledger", "Workspaces and scanner keys"]],
  ["Next", "bg-accent", ["Helm chart for the agent", "GitHub App that checks pull requests", "Slack and PagerDuty alerts", "Row-level security in Postgres"]],
  ["Later", "bg-muted", ["The same kill switch for other credentials a company issues itself: internal CAs, SSH CAs, databases, Vault tokens", "Feeds from leak finders"]],
];

export function Roadmap() {
  return (
    <section id="roadmap" className="scroll-mt-16 border-b-2 border-line py-20 lg:py-28">
      <h2 className={`text-[33px] leading-[1.15] lg:text-[44px] ${heading}`}>Where it goes next</h2>
      <p className="mt-4 mb-10 max-w-xl text-muted">Kubernetes first, because every cluster is its own issuer and nobody else can kill its keys.</p>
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

const EVIDENCE: [string, string, string, string][] = [
  ["64%", "of valid secrets leaked in 2022 still worked in 2026.", "GitGuardian, State of Secrets Sprawl 2026",
    "https://www.gitguardian.com/state-of-secrets-sprawl-report-2026"],
  ["81%", "of leaked keys reported to their owners still worked six months later.", "Truffle Security, 2025 study",
    "https://www.bleepingcomputer.com/news/security/truffle-security-launches-program-to-revoke-14-million-live-secrets/"],
  ["72% to 11%", "of leaked Google Cloud keys left active, once Google stopped only notifying owners and disabled the keys itself.",
    "Google, as reported by Truffle Security", "https://www.bleepingcomputer.com/news/security/truffle-security-launches-program-to-revoke-14-million-live-secrets/"],
  ["5.8%", "of 35,832 security reports sent to site owners were ever received.", "Stock et al., USENIX Security 2016",
    "https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/stock"],
];

/** Why this matters, in other people's numbers, each with its source. */
export function Evidence() {
  return (
    <Section id="why" title="Finding leaks is solved. Killing them is not." note="Telling owners rarely works. What works is the issuer killing the key. In Kubernetes every cluster is its own issuer, and it cannot even revoke a client certificate.">
      <div className="grid gap-6 sm:grid-cols-2">
        {EVIDENCE.map(([number, text, source, href]) => (
          <figure key={number} className="border-t-[3px] border-ink pt-4">
            <p className="font-pixel text-[33px] leading-none">{number}</p>
            <p className="mt-3">{text}</p>
            <figcaption className="mt-2 text-sm text-muted">
              <a href={href} className="underline decoration-line underline-offset-4 hover:text-ink">{source}</a>
            </figcaption>
          </figure>
        ))}
      </div>
      <p className="mt-8 max-w-2xl text-sm text-muted">
        Kubernetes has no way to revoke a client certificate (CIS Kubernetes Benchmark, 3.1.1), and the usual way to check a
        leaked cluster key is to log in with it. That leaves whoever finds one with no safe way to act, and the owner with
        no way to prove the fix worked.
      </p>
    </Section>
  );
}

const LOOP: [string, string][] = [
  ["Find", "The scanner reads repos, CI logs and Helm values, also inside base64, and fails the build when it finds one."],
  ["Prove", "Its signature is checked against the cluster's public keys, or its CA against the server. Nobody logs in."],
  ["Route", "If the cluster's owner registered, the leak goes to them through KubeProof, not into an inbox nobody reads."],
  ["Kill", "The owner's agent checks inside the cluster and, if they allow it, deletes the one pod or Secret that keeps it working."],
  ["Prove it dead", "KubeProof signs a certificate. Anyone can check it, and nobody had to use the credential to get it."],
];

export function Loop() {
  return (
    <Section id="loop" title="From leak to proof of death" note="Every step without using the credential. The agent is open source and changes nothing unless the owner allows it.">
      <ol className="space-y-6">
        {LOOP.map(([name, text], i) => (
          <li key={name} className="grid grid-cols-[48px_1fr] gap-4 border-b border-line pb-6 last:border-b-0">
            <span className="font-pixel text-[22px] text-accent">{String(i + 1).padStart(2, "0")}</span>
            <span>
              <span className="block font-pixel text-lg">{name}</span>
              <span className="mt-1 block text-muted">{text}</span>
            </span>
          </li>
        ))}
      </ol>
    </Section>
  );
}
