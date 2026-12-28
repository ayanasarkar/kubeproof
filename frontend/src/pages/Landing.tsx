import { useCallback, useState } from "react";
import { Link } from "react-router-dom";
import Dither from "../landing/Dither";
import Dog from "../landing/Dog";
import { ScrollFill } from "../landing/extras";
import Header from "../landing/Header";
import Intro, { shouldPlayIntro } from "../landing/Intro";
import HeroPixels from "../landing/HeroPixels";
import { Scramble } from "../landing/motion";
import { Checks, Compare, Developers, Evidence, Faq, Loop, Product, Report, Roadmap } from "../landing/Sections";
import { heading, Logo, orange, outline, wrap } from "../landing/shared";
import Specimen from "../landing/Specimen";
import Trace from "../landing/Trace";

export default function Landing() {
  // play: intro only. exit: the page appears behind the leaving intro. done: page only.
  const [phase, setPhase] = useState<"play" | "exit" | "done">(() => (shouldPlayIntro() ? "play" : "done"));
  // the dog can be sent away, and stays away
  const [dog, setDog] = useState(() => {
    try {
      return localStorage.getItem("dog") !== "hidden";
    } catch {
      return true;
    }
  });
  const showDog = (show: boolean) => {
    setDog(show);
    try {
      localStorage.setItem("dog", show ? "shown" : "hidden");
    } catch {
      // Storage can be blocked. The choice then lasts until the page reloads.
    }
  };
  const exit = useCallback(() => setPhase("exit"), []);
  const done = useCallback(() => setPhase("done"), []);
  const replay = () => {
    window.scrollTo({ top: 0, behavior: "instant" });
    setPhase("play");
  };
  const intro = phase !== "done" && <Intro exiting={phase === "exit"} onExit={exit} onDone={done} />;
  if (phase === "play") return <div className="min-h-screen">{intro}</div>;

  return (
    <div id="top" className="min-h-screen">
      {intro}
      <Header />

      <main>
        {/* the hero runs edge to edge so its texture can too */}
        <div className="relative isolate border-b-2 border-ink">
          <Dither />
          <section className={`${wrap} grid items-center gap-6 pt-28 pb-28 lg:grid-cols-[1.05fr_0.95fr] lg:pt-32 lg:pb-40`}>
            <div className="relative">
              <h1 className={`text-[55px] leading-[1.05] sm:text-[88px] xl:text-[99px] ${heading}`}>
                <Scramble text="Kill" duration={450} /><br /><Scramble text="leaked" duration={750} /><br /><span className="whitespace-nowrap"><Scramble text="keys." duration={1050} /><span className="caret ml-2 inline-block h-[0.7em] w-[0.4em] bg-accent" aria-hidden="true" /></span>
              </h1>
              <p className="mt-7 max-w-md text-lg text-muted">
                A Kubernetes token or kubeconfig leaked. KubeProof proves it is real, gets it to the cluster's owner, kills it
                from inside their cluster, and signs a certificate that it is dead. Nobody ever logs in with it.
              </p>
              <div className="mt-8 flex flex-col gap-4 sm:flex-row">
                <Link to="/analyze" className={`${orange} h-12 px-7`}>Analyze a credential</Link>
                <a href="#why" className={`${outline} h-12 px-7`}>Why this matters</a>
              </div>
            </div>
            <HeroPixels />
          </section>
        </div>

        <Trace />

        <div className={`${wrap} pt-16`}>
          <Specimen />
          <Evidence />
          <Loop />
          <Product />
          <Checks />
          <Compare />
          <Report />
          <Developers />
          <Roadmap />
          <Faq />

          <section className="px-drop my-24 flex flex-col items-start gap-8 bg-accent p-7 text-on-accent [--edge:var(--color-ink)] lg:flex-row lg:items-end lg:justify-between lg:p-12">
            <ScrollFill text="Found one? Prove it. Kill it. Prove it's dead." className={`max-w-3xl text-[33px] leading-[1.15] lg:text-[55px] ${heading}`} />
            <Link to="/analyze" className="px px-press px-fill m-[3px] shrink-0 bg-bg px-8 py-3.5 font-pixel text-sm text-ink [--fill-ink:var(--color-bg)] [--fill:var(--color-ink)]">Analyze a credential</Link>
          </section>
        </div>
      </main>

      <footer className={`border-t-2 border-ink ${dog ? "pb-32 sm:pb-36" : ""}`}>
        <div className={`${wrap} flex flex-col gap-5 py-8 text-sm text-muted sm:flex-row sm:items-center sm:justify-between`}>
          <span className="text-ink"><Logo /></span>
          <span>KubeProof, by team siGnal9. It never uses the credential.</span>
          <span className="flex gap-6">
            <a href="https://github.com/ayanasarkar/kubeproof" className="hover:text-ink">GitHub</a>
            <button type="button" onClick={replay} className="hover:text-ink">Replay intro</button>
            <button type="button" onClick={() => showDog(!dog)} className="hover:text-ink">{dog ? "Hide Sniff" : "Show Sniff"}</button>
          </span>
        </div>
      </footer>
      {dog && <Dog onHide={() => showDog(false)} />}
    </div>
  );
}
