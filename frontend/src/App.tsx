import { Route, Routes } from "react-router-dom";
import Shell from "./components/Shell";
import Analyze from "./pages/Analyze";
import FindingDetail from "./pages/FindingDetail";
import Findings from "./pages/Findings";
import Landing from "./pages/Landing";
import Registry from "./pages/Registry";

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route element={<Shell />}>
        <Route path="/analyze" element={<Analyze />} />
        <Route path="/findings" element={<Findings />} />
        <Route path="/findings/:id" element={<FindingDetail />} />
        <Route path="/registry" element={<Registry />} />
      </Route>
      <Route path="*" element={<Landing />} />
    </Routes>
  );
}
