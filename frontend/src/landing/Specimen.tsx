// The hero: a leaked credential, large. Pick a part to see what it gives away.
import { useEffect, useState } from "react";
import { Tabs } from "./extras";
import { Scramble } from "./motion";
import { HEADER, PAYLOAD, SIGNATURE } from "./shared";

type Part = { text: string; title: string; found: string; join?: string };

const SAMPLES: Record<"token" | "kubeconfig", { name: string; parts: Part[]; facts: [string, string][] }> = {
  token: {
    name: "staging-1",
    parts: [
      { text: HEADER, join: ".", title: "Which key signed it", found: '{"alg":"RS256","kid":"demo"}' },
      { text: PAYLOAD, join: ".", title: "Who issued it", found: "…/projects/demo-shop-test/locations/asia-south1/clusters/staging-1" },
      { text: SIGNATURE, title: "Whether that is true", found: "The signature matches the issuer's public key." },
    ],
    facts: [
      ["Cluster", "GKE, asia-south1"],
      ["Likely owner", "Project demo-shop-test (medium)"],
      ["Signature", "Verified"],
      ["Alive?", "Possibly: ask the owner's agent"],
    ],
  },
  kubeconfig: {
    name: "api.example.com",
    parts: [
      { text: "server: https://api.example.com:6443", title: "Where it points", found: "A public host name, so an owner can be looked up." },
      { text: "certificate-authority-data: LS0tLS1CRUdJTiBDRVJU…", title: "Who vouches for that server", found: "This CA signed the server's certificate." },
      { text: "client-key-data: ████████████████████", title: "The secret", found: "Never sent to the cluster and never stored." },
    ],
    facts: [
      ["Server", "api.example.com:6443"],
      ["Likely owner", "example.com (high)"],
      ["Certificate", "Matched"],
      ["Alive?", "Yes, and it can't be revoked"],
    ],
  },
};

export default function Specimen() {
  const [kind, setKind] = useState<keyof typeof SAMPLES>("token");
  const [active, setActive] = useState(0);
  const [auto, setAuto] = useState(true); // steps through once, until the reader takes over
  const sample = SAMPLES[kind];

  useEffect(() => {
    if (!auto || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    if (active >= 2) return;
    const timer = setTimeout(() => setActive(active + 1), active === 0 ? 2200 : 2800);
    return () => clearTimeout(timer);
  }, [active, auto]);

  const pick = (i: number) => {
    setAuto(false);
    setActive(i);
  };

  return (
    <section id="how" className="px scroll-mt-24 bg-panel px-4 sm:px-7" aria-label="Sample credential">
      <div className="flex flex-wrap items-center justify-between gap-3 py-3">
        <Tabs
          tabs={[["token", "Service account token"], ["kubeconfig", "Kubeconfig"]]}
          value={kind}
          onChange={(key) => { setKind(key); setActive(0); setAuto(true); }}
        />
        <span className="text-sm text-muted">Made-up sample. Select a part.</span>
      </div>

      <div className={`border-t border-line py-7 font-mono text-[14px] leading-8 break-all sm:text-[22px] sm:leading-[44px] ${kind === "kubeconfig" ? "flex flex-col items-start" : ""}`}>
        {sample.parts.map((part, i) => (
          <span key={part.text}>
            {/* A span, not a button, so long strings wrap like text. */}
            <span role="button" tabIndex={0} aria-pressed={active === i}
              onClick={() => pick(i)} onMouseEnter={() => pick(i)}
              onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), pick(i))}
              className={`box-decoration-clone cursor-pointer px-1 motion-safe:transition-colors motion-safe:duration-300 ${active === i ? "bg-accent text-on-accent" : "text-muted hover:text-ink"}`}>
              {part.text}
            </span>
            {part.join}
          </span>
        ))}
      </div>

      <div className="grid gap-2 border-t border-line py-5 lg:grid-cols-[280px_1fr] lg:gap-8" aria-live="polite">
        <b className="font-pixel text-base font-normal">{sample.parts[active].title}</b>
        <span className="font-mono text-sm leading-7 break-all sm:text-base">
          {/* the answer decodes out of the characters of the part you picked */}
          <Scramble key={sample.parts[active].found} text={sample.parts[active].found} from={sample.parts[active].text.replace(/ /g, "")} duration={800} />
        </span>
      </div>

      <div className="grid gap-6 border-t border-line py-7 lg:grid-cols-[280px_1fr] lg:gap-8">
        <div>
          <b className={`block font-pixel font-normal break-all ${sample.name.length > 10 ? "text-[22px]" : "text-[33px]"}`}><Scramble key={sample.name} text={sample.name} /></b>
          <span className="mt-2 inline-flex items-center gap-2 text-sm font-semibold"><i className="size-2 bg-accent" />Possibly live</span>
        </div>
        <dl className="grid grid-cols-2 gap-x-6 gap-y-5 lg:grid-cols-4">
          {sample.facts.map(([label, value]) => (
            <div key={label}>
              <dt className="text-sm text-muted">{label}</dt>
              <dd className="mt-1 font-semibold break-words">{value}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}
