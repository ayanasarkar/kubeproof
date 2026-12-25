import type { ComponentProps, ReactNode } from 'react'

export function Button(props: ComponentProps<'button'>) {
  return (
    <button
      type="button"
      {...props}
      className="rounded bg-slate-900 px-4 py-2 text-white hover:bg-slate-700 disabled:opacity-50"
    />
  )
}

export function Card({ children }: { children: ReactNode }) {
  return <div className="rounded-lg border border-slate-200 bg-white p-4">{children}</div>
}

const tones = {
  gray: 'bg-slate-200 text-slate-800',
  red: 'bg-red-100 text-red-800',
  amber: 'bg-amber-100 text-amber-800',
  green: 'bg-green-100 text-green-800',
}

export function Badge({ tone = 'gray', children }: { tone?: keyof typeof tones; children: ReactNode }) {
  return <span className={`rounded-full px-2 py-1 text-sm ${tones[tone]}`}>{children}</span>
}

export function Loader() {
  return <p role="status" className="animate-pulse text-slate-600">Loading…</p>
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-slate-300 p-8 text-center">
      <h2 className="font-semibold">{title}</h2>
      <div className="mt-2 text-slate-600">{children}</div>
    </div>
  )
}