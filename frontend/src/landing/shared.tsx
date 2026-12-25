// A made-up token in its three real parts.
export const HEADER = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImRlbW8ifQ";
export const PAYLOAD = "eyJpc3MiOiJodHRwczovL2NvbnRhaW5lci5nb29nbGVhcGlzLmNvbS92MS9wcm9qZWN0cy9kZW1vLXNob3AtdGVzdC9sb2NhdGlvbnMvYXNpYS1zb3V0aDEvY2x1c3RlcnMvc3RhZ2luZy0xIn0";
export const SIGNATURE = "c2FtcGxlLXNpZ25hdHVyZS1ub3QtcmVhbA";

export const wrap = "mx-auto w-full max-w-[1240px] px-5 sm:px-8";
export const heading = "font-pixel font-normal tracking-[-0.03em] text-balance";

const button = "px px-press px-fill m-[3px] inline-flex items-center justify-center px-5 py-2.5 font-pixel text-sm";
export const solid = `${button} bg-ink text-bg [--fill-ink:var(--color-on-accent)] [--fill:var(--color-accent)]`;
export const orange = `${button} bg-accent text-on-accent [--edge:var(--color-accent)] [--fill-ink:var(--color-bg)] [--fill:var(--color-ink)]`;
export const outline = `${button} bg-bg [--fill-ink:var(--color-bg)] [--fill:var(--color-ink)]`;

export function Logo() {
  return (
    <span className="inline-flex items-center gap-2.5 font-pixel text-lg">
      <span className="flex flex-col gap-[3px]" aria-hidden="true">
        <i className="h-[3px] w-[18px] bg-ink" />
        <i className="h-[3px] w-3 bg-accent" />
        <i className="h-[3px] w-[18px] bg-ink" />
      </span>
      KubeProof
    </span>
  );
}
