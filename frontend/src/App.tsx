import { BrowserRouter, Link, NavLink, Outlet, Route, Routes, useParams } from 'react-router'
import { EmptyState } from './components'
const links = [
  { to: '/', label: 'Home' },
  { to: '/analyze', label: 'Analyze' },
  { to: '/findings', label: 'Findings' },
]

function Layout() {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="border-b border-slate-200 bg-white px-6 py-4 font-semibold">
        KubeProof
      </header>
      <div className="flex">
        <nav className="flex w-48 shrink-0 flex-col gap-1 p-4">
          {links.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              className={({ isActive }) =>
                `rounded px-3 py-2 ${isActive ? 'bg-slate-900 text-white' : 'hover:bg-slate-200'}`
              }
            >
              {link.label}
            </NavLink>
          ))}
        </nav>
        <main className="flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

function Page({ title }: { title: string }) {
  return (
    <>
      <h1 className="mb-4 text-2xl font-bold">{title}</h1>
      <EmptyState title="Nothing here yet">This page is a placeholder.</EmptyState>
    </>
  )
}
function Findings() {
  return (
    <>
      <Page title="Findings" />
      <Link className="underline" to="/findings/1">Open sample finding</Link>
    </>
  )
}

function FindingDetail() {
  const { id } = useParams()
  return <Page title={`Finding ${id}`} />
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<Page title="Home" />} />
          <Route path="/analyze" element={<Page title="Analyze" />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/findings/:id" element={<FindingDetail />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}