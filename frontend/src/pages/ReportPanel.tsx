import { useState } from "react";
import { api } from "../api";
import { Button, Card, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";

export default function ReportPanel({ id }: { id: string }) {
  const { data, error, retry } = useLoad(() => api.report(id), id);
  const [note, setNote] = useState("");

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setNote("Copied");
    } catch {
      setNote("Could not copy. Select the text instead.");
    }
    setTimeout(() => setNote(""), 2500);
  }

  function download(text: string) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `kubeproof-report-${id}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (error) return <ErrorState message={error} onRetry={retry} />;
  if (!data) return <Loader label="Writing the report" />;
  return (
    <Card>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <h2 className="mr-auto font-semibold">Disclosure report</h2>
        <span role="status" className="text-sm text-muted">{note}</span>
        <div className="flex gap-2">
          <Button variant="secondary" onClick={() => copy(data.text)}>Copy</Button>
          <Button variant="secondary" onClick={() => download(data.text)}>Download</Button>
        </div>
      </div>
      <pre className="whitespace-pre-wrap break-words font-mono text-sm">{data.text}</pre>
    </Card>
  );
}
