"use client";

import Link from "next/link";
import type { EngineRequest } from "@/lib/types";
import { AdvisorAction } from "@/components/advisor-actions";
import { Async, Card, Empty, Notice } from "@/components/ui";
import { useApi } from "@/lib/api";

interface Verification {
  verdict: string;
  checked: number;
  problem_count: number;
  warning_count: number;
  problems: {
    item_id: string;
    title: string;
    check: string;
    message: string;
  }[];
  warnings: {
    item_id: string;
    title: string;
    check: string;
    message: string;
  }[];
  note: string;
}
interface Proposal {
  library_id?: string;
  playbook_id?: string;
  profile_id?: string;
  title: string;
  reason: string;
  attack?: string[];
  requires_approval?: boolean;
  approval_steps?: string[];
  platform?: string;
}
interface Advice {
  label: string;
  notes: string[];
  hunts: Proposal[];
  playbooks: Proposal[];
  collections: Proposal[];
  iocs: {
    count: number;
    truncated: boolean;
    skipped: { type: string; reason: string }[];
    csv: string;
    enrichment: string;
  };
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function VerifierCard({ requestId }: { requestId: string }) {
  const q = useApi<Verification>(`/engine/requests/${requestId}/verification`);
  return (
    <Async q={q}>
      {(v) => (
        <Card
          title="Verifier"
          hint="Checks that every finding cites evidence, a hash, a run, a tool and a known rule. It judges support, not correctness."
        >
          {v.verdict === "passed" ? (
            <p className="small">
              Verification passed · {v.checked} finding(s) checked,{" "}
              {v.warning_count} warning(s).
            </p>
          ) : (
            <Notice
              tone="danger"
              title={`Report blocked: ${v.problem_count} problem(s)`}
            >
              <ul style={{ margin: "4px 0 0", paddingInlineStart: 18 }}>
                {v.problems.map((p, i) => (
                  <li key={i} className="small">
                    <b>{p.check}</b>: {p.message}{" "}
                    <span className="faint">
                      ({p.item_id} · {p.title})
                    </span>
                  </li>
                ))}
              </ul>
            </Notice>
          )}
          {v.warnings.length > 0 && (
            <ul
              style={{ margin: "8px 0 0", paddingInlineStart: 18 }}
              className="small muted"
            >
              {v.warnings.map((w, i) => (
                <li key={i}>
                  {w.item_id} · {w.check} · {w.message}
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </Async>
  );
}

export function AdviceView({ req }: { req: EngineRequest }) {
  const requestId = req.id;
  const q = useApi<Advice>(`/engine/requests/${requestId}/advice`);
  return (
    <Async q={q}>
      {(a) => (
        <div className="stack">
          <Notice tone="info" title="Proposed by fixed rules">
            {a.label}. Opening this page runs no action. Review each proposal
            before confirming. Collection approvals still apply.
          </Notice>
          {a.notes.map((note, i) => (
            <p key={i}>{note}</p>
          ))}
          <Card title="Hunts to consider" flush>
            {a.hunts.length === 0 ? (
              <p className="small muted" style={{ padding: 16 }}>
                None matched the recorded data.
              </p>
            ) : (
              <table className="table">
                <tbody>
                  {a.hunts.map((h) => (
                    <tr key={h.library_id}>
                      <td>
                        <b>{h.title}</b>
                        <div className="small muted">
                          {h.reason}
                          {h.attack?.length ? ` · ${h.attack.join(", ")}` : ""}
                        </div>
                      </td>
                      <td>
                        <Link href={"/hunts"} className="small">
                          Open hunts
                        </Link>
                        <AdvisorAction req={req} proposal={h} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          <Card title="Incident playbooks" flush>
            {a.playbooks.length === 0 ? (
              <p className="small muted" style={{ padding: 16 }}>
                No findings pointed to a playbook category.
              </p>
            ) : (
              <table className="table">
                <tbody>
                  {a.playbooks.map((p) => (
                    <tr key={p.playbook_id}>
                      <td>
                        <b>{p.title}</b>
                        <div className="small muted">
                          {p.reason}
                          {p.approval_steps?.length
                            ? ` · approval needed for: ${p.approval_steps.join(", ")}`
                            : ""}
                        </div>
                      </td>
                      <td>
                        <Link href={"/incidents"} className="small">
                          Open incidents
                        </Link>
                        <AdvisorAction req={req} proposal={p} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          <Card title="Endpoint collection profiles" flush>
            {a.collections.length === 0 ? (
              <p className="small muted" style={{ padding: 16 }}>
                No platform could be inferred.
              </p>
            ) : (
              <table className="table">
                <tbody>
                  {a.collections.map((c) => (
                    <tr key={c.profile_id}>
                      <td>
                        <b>{c.title}</b>
                        <div className="small muted">
                          {c.reason} · {c.platform}
                          {c.requires_approval
                            ? " · needs approval before anything is collected"
                            : ""}
                        </div>
                      </td>
                      <td>
                        <Link href="/endpoints" className="small">
                          Open endpoints
                        </Link>
                        <AdvisorAction req={req} proposal={c} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          <Card
            title="Indicators as an offline IOC list"
            hint={a.iocs.enrichment}
          >
            {a.iocs.count === 0 ? (
              <>
                <Empty title="No importable indicators" />
                <button className="btn btn-sm" disabled>
                  Download IOC CSV (0)
                </button>
              </>
            ) : (
              <div className="row">
                <span className="small">
                  {a.iocs.count} indicator(s)
                  {a.iocs.truncated ? " (truncated)" : ""}
                  {a.iocs.skipped.length
                    ? `, ${a.iocs.skipped.length} skipped`
                    : ""}
                </span>
                <button
                  className="btn btn-sm"
                  onClick={() => download("indicators.csv", a.iocs.csv)}
                >
                  Download IOC CSV ({a.iocs.count})
                </button>
                <AdvisorAction
                  req={req}
                  proposal={{
                    title: "Import " + a.iocs.count + " recorded indicators",
                    csv: a.iocs.csv,
                  }}
                />
              </div>
            )}
          </Card>
        </div>
      )}
    </Async>
  );
}
