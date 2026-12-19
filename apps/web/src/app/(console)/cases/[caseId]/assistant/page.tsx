"use client";
import Link from "next/link";
import { useState } from "react";
import { Search, Sparkles } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Card, Notice, errText } from "@/components/ui";
import { api } from "@/lib/api";

type Ref = { request_id: string; record_id: string };
type Draft = Ref & {
  title: string;
  goal: string;
  narrative: string;
  group: string;
};
type Answer = {
  ai_reviews: { role: string; name: string; suggestion: Draft | null }[];
  hits: (Ref & {
    group: string;
    title: string;
    detail: string;
    severity?: string;
    agent?: string;
  })[];
  matches: number;
  runs: number;
  older_requests: boolean;
  provider: string;
  model: string;
  model_status: "off" | "suggested" | "unavailable";
  suggestion:
    | (Ref & { title: string; goal: string; narrative: string; group: string })
    | null;
};
const views = [
  ["all", "Investigation records"],
  ["hunts", "Case hunts"],
  ["gaps", "Coverage gaps"],
  ["findings", "What was found?"],
  ["timeline", "What happened and when?"],
  ["correlations", "What is connected?"],
  ["hypotheses", "What needs verification?"],
  ["observations", "What did tools observe?"],
] as const;

export default function AssistantPage() {
  const { caseId } = useCase();
  return <SearchPanel key={caseId} caseId={caseId} />;
}
function SearchPanel({ caseId }: { caseId: string }) {
  const [query, setQuery] = useState("");
  const [view, setView] = useState("all");
  const { requests } = useCase();
  const [requestId, setRequestId] = useState("");
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const base = "/cases/" + caseId + "/investigations";
  async function search(consent_model = "", ai_team = false) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setAnswer(
        await api.post<Answer>("/cases/" + caseId + "/engine/assistant", {
          view,
          query,
          request_id: view === "hunts" ? "" : requestId.trim(),
          consent_model,
          ai_team,
          ...(consent_model ? { consent_provider: answer?.provider } : {}),
        }),
      );
    } catch (e) {
      setAnswer(null);
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  const recommendation = answer?.suggestion;
  return (
    <div className="stack">
      <Card
        title="Case assistant"
        hint="Search the latest 10 requests, one investigation by ID, or case hunts. No model required."
      >
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void search();
          }}
        >
          <div className="row">
            {views.map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={view === id ? "btn btn-primary" : "btn"}
                aria-pressed={view === id}
                disabled={busy}
                onClick={() => {
                  setView(id);
                  setAnswer(null);
                }}
              >
                {label}
              </button>
            ))}
          </div>
          {view !== "hunts" && (
            <label>
              Investigation ID
              <input
                className="input"
                list="assistant-runs"
                value={requestId}
                disabled={busy}
                maxLength={128}
                placeholder="Latest 10 requests"
                onChange={(e) => {
                  setRequestId(e.target.value);
                  setAnswer(null);
                }}
              />
              <datalist id="assistant-runs">
                {requests.data?.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.status}
                  </option>
                ))}
              </datalist>
            </label>
          )}
          <label>
            Text or record ID
            <input
              className="input"
              maxLength={160}
              placeholder="Address, account, timestamp or phrase"
              disabled={busy}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setAnswer(null);
              }}
            />
          </label>
          <div className="row">
            <button className="btn btn-primary" disabled={busy}>
              <Search size={16} />
              Search case
            </button>
            {busy && <span role="status">Checking records…</span>}
          </div>
        </form>
        {error && <Notice tone="danger">{error}</Notice>}
      </Card>
      {answer && (
        <>
          <div role="status">
            {answer.matches} matches{" "}
            {view === "hunts"
              ? "in case hunts"
              : `across ${answer.runs} investigations`}{" "}
            · showing {answer.hits.length} excerpts
            {answer.older_requests ? " · older requests excluded" : ""}
          </div>
          {!answer.hits.length && (
            <Notice tone="info">
              No supporting records in this search. Try another view or check
              investigation coverage.
            </Notice>
          )}
          {answer.model && answer.hits.length > 0 && (
            <Card
              title="Optional AI review"
              hint="Each review sends categories, severity bands and specialist IDs for up to 30 matching records. No evidence text, filenames or query. AI hypotheses and citations are saved in the case audit. No actions run."
            >
              {answer.provider !== "local" && (
                <Notice tone="warn">
                  External service · {answer.provider}. These categories will
                  leave your server. Check the case sharing policy before
                  allowing.
                </Notice>
              )}
              <button
                className="btn"
                disabled={busy}
                onClick={() => void search(answer.model)}
              >
                <Sparkles size={16} />
                Allow one suggestion · {answer.provider} / {answer.model}
              </button>
              <div className="stack-sm">
                <p className="small muted">
                  Team review uses the same provider for up to three calls. An
                  AI coordinator chooses one or two eligible reviewers. Each
                  receives only its matching categories, severity bands and
                  specialist IDs. Charges may apply.
                </p>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() => void search(answer.model, true)}
                >
                  <Sparkles size={16} /> Allow team once · {answer.provider} /{" "}
                  {answer.model}
                </button>
              </div>
              {!!answer.ai_reviews.length && (
                <section aria-label="AI review team" className="stack-sm">
                  <strong>
                    AI coordinator · {answer.ai_reviews.length} assigned
                  </strong>
                  {answer.ai_reviews.map(({ role, name, suggestion }) => {
                    const index = answer.hits.findIndex(
                      (h) =>
                        h.group === suggestion?.group &&
                        h.request_id === suggestion.request_id &&
                        h.record_id === suggestion.record_id,
                    );
                    return (
                      <Notice key={role} tone={suggestion ? "info" : "warn"}>
                        <strong>{name}</strong>
                        {suggestion && index >= 0 ? (
                          <p>
                            AI hypothesis · {suggestion.narrative}{" "}
                            <a href={"#hit-" + index}>
                              Source {suggestion.record_id}
                            </a>{" "}
                            ·{" "}
                            <Link
                              href={
                                base +
                                "?goal=" +
                                encodeURIComponent(suggestion.goal)
                              }
                            >
                              Review {suggestion.title} plan
                            </Link>
                          </p>
                        ) : (
                          <p>No supported recommendation from this reviewer.</p>
                        )}
                      </Notice>
                    );
                  })}
                </section>
              )}
              {answer.model_status === "unavailable" && (
                <Notice tone="warn">
                  No valid model suggestion. The recorded results remain
                  available.
                </Notice>
              )}
              {recommendation && (
                <Notice tone="info">
                  AI hypothesis · {recommendation.narrative} Review{" "}
                  <a
                    href={
                      "#hit-" +
                      answer.hits.findIndex(
                        (h) =>
                          h.group === recommendation.group &&
                          h.record_id === recommendation.record_id &&
                          h.request_id === recommendation.request_id,
                      )
                    }
                  >
                    {recommendation.record_id}
                  </a>{" "}
                  then{" "}
                  <Link
                    href={
                      base + "?goal=" + encodeURIComponent(recommendation.goal)
                    }
                  >
                    review {recommendation.title} in the Director
                  </Link>
                  .
                </Notice>
              )}
            </Card>
          )}
          {answer.hits.map((hit, i) => (
            <section
              id={"hit-" + i}
              key={hit.request_id + hit.group + hit.record_id}
            >
              <Card
                title={hit.title}
                hint={[hit.group.replaceAll("_", " "), hit.severity, hit.agent]
                  .filter(Boolean)
                  .join(" · ")}
              >
                <p className="break" dir="auto">
                  {hit.detail}
                </p>
                <div className="row small">
                  <code className="break">{hit.record_id}</code>
                  {hit.group === "hunts" ? (
                    <Link href={"/hunts/" + encodeURIComponent(hit.record_id)}>
                      Open hunt →
                    </Link>
                  ) : (
                    <Link href={base + "/" + hit.request_id}>
                      Open investigation {hit.request_id.slice(0, 8)} →
                    </Link>
                  )}
                </div>
              </Card>
            </section>
          ))}
        </>
      )}
    </div>
  );
}
