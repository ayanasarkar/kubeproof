import { Route, Routes } from "react-router-dom";
import Shell from "./components/Shell";
import Analyze from "./pages/Analyze";
import Certificate from "./pages/Certificate";
import FindingDetail from "./pages/FindingDetail";
import Findings from "./pages/Findings";
import Landing from "./pages/Landing";
import Registry from "./pages/Registry";
import Settings from "./pages/Settings";

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      {/* public on purpose: a death certificate is meant to be passed around and checked */}
      <Route path="/certificates/:id" element={<Certificate />} />
      <Route element={<Shell />}>
        <Route path="/analyze" element={<Analyze />} />
        <Route path="/findings" element={<Findings />} />
        <Route path="/findings/:id" element={<FindingDetail />} />
        <Route path="/registry" element={<Registry />} />
        <Route path="/settings" element={<Settings />} />
      </Route>
      <Route path="*" element={<Landing />} />
    </Routes>
  );
}
